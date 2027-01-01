// Vista Ideias, Rotinas Prontas e Brainstorming Personalizado.
// Módulo 100% lazy (0 B na Faixa 1, <= 60 KiB gzip).
// Regras invioláveis: CSP C-8 / Trusted Types (só createElement/textContent, sem style inline nem HTML cru),
// revelação M-73 em todo texto dinâmico/de catálogo, trava humana A4/S-24 (nunca envia pedido nem
// liga rotina sozinho) e ocultação completa para so_apps.

import { h, botao, limpar, icone } from '../dom.js';
import { chamar, novaChave, ErroApi, mensagemAmigavel, ehIndisponivel, enc } from '../api.js';
import { estado, ouvir, emitir, sinalAreaAtual, geracaoValida, podeEscrever, ehSoApps, logado, vistaVisivel } from '../estado.js';
import { resolverIdSessao } from './sessao-id.js';
import { abrirDialogo, confirmar, avisar } from '../dialogos.js';
import { revelarEm, contarOcultos } from '../revelar.js';
import { esqueleto } from '../vistas.js';
import { txt, tempoRelativo } from '../util.js';
import { pedirPraIa, textoLimpoParaPedido } from './pedir-ia.js';
import { protegerSegredos, paraIsoNoFuso } from './n3a-compositor.js';
import { fraseCron } from './n3b-agenda.js';
import { animarSaida, reduzido } from './motion.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

// ---------- 15 ícones fechados do contrato v2 + fallback centelha + check ----------
export const ICONES_IDEIA = {
  alvo: ['M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18z', 'M12 7a5 5 0 1 0 0 10a5 5 0 0 0 0-10z', 'M12 11a1 1 0 1 0 0 2a1 1 0 0 0 0-2z'],
  'caixa-entrada': ['M4 4h16v16H4z', 'M4 13h5l2 3h2l2-3h5'],
  calendario: ['M5 6h14v14H5z', 'M8 3v4', 'M16 3v4', 'M5 10h14'],
  cifrao: ['M12 2v20', 'M16.5 6.5c0-2-2-3-4.5-3s-4.5 1-4.5 3 1.5 2.7 4.5 3.3 4.5 1.3 4.5 3.4-2 3.3-4.5 3.3-4.5-1.2-4.5-3.3'],
  doc: ['M6 3h9l4 4v14H6z', 'M14 3v5h5', 'M9 12h6', 'M9 16h4'],
  equipe: ['M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z', 'M3 20a6 6 0 0 1 12 0', 'M16.5 11a2.5 2.5 0 1 0 0-5', 'M17 14a4.5 4.5 0 0 1 4 4.5'],
  escudo: ['M12 3l7 3v5c0 4.6-3 8.3-7 10-4-1.7-7-5.4-7-10V6z', 'M9.5 12l1.8 1.8 3.4-3.6'],
  grafico: ['M4 19h16', 'M7 15v-4', 'M12 15V7', 'M17 15v-6'],
  lua: ['M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z'],
  lupa: ['M11 4a7 7 0 1 0 0 14a7 7 0 0 0 0-14z', 'M20 20l-4-4'],
  mala: ['M4 8h16v11H4z', 'M9 8V5.5A1.5 1.5 0 0 1 10.5 4h3A1.5 1.5 0 0 1 15 5.5V8', 'M4 13h16'],
  microfone: ['M9 6a3 3 0 1 1 6 0v5a3 3 0 1 1-6 0z', 'M6 11a6 6 0 0 0 12 0', 'M12 17v4', 'M9 21h6'],
  raio: ['M13 2L5 13h6l-1 9 9-12h-6z'],
  relogio: ['M12 4a8 8 0 1 0 0 16a8 8 0 0 0 0-16z', 'M12 8v4l3 2'],
  sacola: ['M6 8h12l-1 12H7z', 'M9 8V6a3 3 0 0 1 6 0v2'],
  centelha: ['M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z', 'M18.5 15.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z'],
  check: ['M5 12.5l4.2 4.2L19 7'],
};

export const CHAVES_ICONE_IDEIA = [
  'alvo', 'caixa-entrada', 'calendario', 'cifrao', 'doc', 'equipe', 'escudo', 'grafico',
  'lua', 'lupa', 'mala', 'microfone', 'raio', 'relogio', 'sacola', 'centelha',
];

const ICONE_BLOCO_INCLUIDO = {
  pesquisa: 'lupa',
  analise: 'grafico',
  tarefa: 'doc',
  tarefa_recorrente: 'relogio',
  agendamento: 'calendario',
  monitoramento: 'escudo',
};

// ---------- 10 categorias fechadas e tons semânticos do contrato ----------
export const CATEGORIAS_PADRAO = [
  { id: 'briefing-gestao', esfera: 'empresa', nome: 'Briefing & Gestão', ordem: 1, tom: 'marca' },
  { id: 'caixa-atendimento', esfera: 'empresa', nome: 'Caixa, E-mail & Atendimento', ordem: 2, tom: 'vez' },
  { id: 'financeiro-custos', esfera: 'empresa', nome: 'Financeiro, Custos & Assinaturas', ordem: 3, tom: 'ok' },
  { id: 'vendas-clientes', esfera: 'empresa', nome: 'Vendas, Clientes & Comercial', ordem: 4, tom: 'marca' },
  { id: 'marketing-radar', esfera: 'empresa', nome: 'Marketing, Conteúdo & Concorrentes', ordem: 5, tom: 'neutro' },
  { id: 'operacao-processos', esfera: 'empresa', nome: 'Operação, Projetos & Compras Corporativas', ordem: 6, tom: 'erro' },
  { id: 'rotina-produtividade', esfera: 'pessoal', nome: 'Rotina & Produtividade', ordem: 7, tom: 'vez' },
  { id: 'financas-pessoais', esfera: 'pessoal', nome: 'Finanças Pessoais', ordem: 8, tom: 'ok' },
  { id: 'compras-pesquisa', esfera: 'pessoal', nome: 'Compras & Comparativos', ordem: 9, tom: 'neutro' },
  { id: 'viagens-habitos', esfera: 'pessoal', nome: 'Viagens, Eventos, Saúde & Estudos', ordem: 10, tom: 'marca' },
];

const MAPA_TOM_CATEGORIA = Object.fromEntries(CATEGORIAS_PADRAO.map((c) => [c.id, c.tom]));

export const ROTULOS_REQUISITO = {
  email: 'E-mail',
  calendario: 'Calendário',
  crm: 'CRM',
  financeiro: 'Financeiro',
  mensagens: 'Mensagens',
  navegador: 'Navegador',
  arquivos: 'Arquivos',
  tarefas: 'Tarefas',
};

const ABAS_IDEIAS = [
  ['para-voce', 'Para você'],
  ['empresa', 'Empresa'],
  ['pessoal', 'Pessoal'],
];

const FILTROS_TIPO = [
  ['todos', 'Todos'],
  ['pedidos', 'Pedidos'],
  ['agendamentos', 'Agendamentos & Rotinas'],
  ['instalados', 'Instalados'],
];

const REPETICOES_AG = [
  ['0', 'Uma vez'],
  ['60', 'A cada hora'],
  ['1440', 'Todo dia'],
  ['10080', 'Toda semana'],
];

const MODELOS_ROTINA_SUGERIDOS = [
  ['', 'Padrão da conta / funcionário'],
  ['antigravity/gemini-4-neon', 'Antigravity · Gemini 4 Neon (síntese e código)'],
  ['antigravity/gemini-4-hydrogen', 'Antigravity · Gemini 4 Hydrogen (triagem e volume)'],
  ['sonnet', 'Claude · Sonnet'],
  ['opus', 'Claude · Opus'],
  ['codex/gpt-6.3-astra', 'Codex · GPT-6.3 Astra'],
];

const ESFORCOS_ROTINA = [
  ['', 'Padrão'],
  ['low', 'Baixo (low)'],
  ['medium', 'Médio (medium)'],
  ['high', 'Alto (high)'],
  ['xhigh', 'Extra alto (xhigh)'],
];

const RE_VAR = /\{\{\s*([a-z_][a-z0-9_]{0,39})\s*\}\}/g;
const RE_VAR_LIVRE = /\{\{\s*([a-zA-Z_][a-zA-Z0-9_]{0,39})\s*\}\}/g;
const RE_VAR_NOME = /^[a-z_][a-z0-9_]{0,39}$/;
const NOTA_CB3 = 'Precisa de uma área com permissão de escrita para abrir sessão/agenda.';
let seqSlugRotina = 0;

function sufixoSlugUnico(tentativa = 0) {
  seqSlugRotina = (seqSlugRotina + 1) % 1679616;
  const t = Date.now().toString(36).slice(-4);
  const s = seqSlugRotina.toString(36);
  const r = Math.floor(Math.random() * 1296).toString(36).padStart(2, '0');
  return `${t}${s}${r}${tentativa ? String(tentativa) : ''}`.replace(/[^a-z0-9]/g, '');
}

/** Gera slug válido [a-z0-9-] (2..=80 chars) compatível com rotinas_so::slug_valido. */
export function slugRotinaUnico(it, sufixo = '') {
  const bruto = txt(it && (it.slug || it.titulo), 'rotina')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  const baseLimpa = /^[a-z0-9]/.test(bruto) ? bruto : `rotina-${bruto || 'ideia'}`;
  const suf = String(sufixo || '').toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 16);
  if (suf) {
    const maxBase = Math.max(2, 79 - suf.length);
    const base = baseLimpa.slice(0, maxBase).replace(/-+$/, '') || 'rotina';
    return `${base}-${suf}`;
  }
  const res = baseLimpa.slice(0, 80).replace(/-+$/, '');
  return res.length >= 2 ? res : `${res || 'r'}0`;
}

// ---------- Helpers puros e exportados para testes ----------

export function garantirCssIdeias() {
  if (typeof document === 'undefined' || !document.head || document.getElementById('css-lazy-ideias')) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-ideias';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/ideias.css', import.meta.url).href;
  document.head.append(link);
}

/** Constrói SVG estático a partir do catálogo fechado (nunca SVG vindo de dados, C-27). */
export function criarIconeIdeia(nome, rotulo = '') {
  const chave = Object.hasOwn(ICONES_IDEIA, nome) ? nome : 'centelha';
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '16');
  svg.setAttribute('height', '16');
  svg.setAttribute('data-icone', chave);
  if (rotulo) {
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', rotulo);
  } else {
    svg.setAttribute('aria-hidden', 'true');
  }
  for (const d of ICONES_IDEIA[chave]) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}

export function tomDaCategoria(categoriaId) {
  return Object.hasOwn(MAPA_TOM_CATEGORIA, categoriaId) ? MAPA_TOM_CATEGORIA[categoriaId] : 'neutro';
}

export function normalizarBusca(s) {
  return String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
}

export function normalizarVariaveisPrompt(corpoPrompt) {
  return String(corpoPrompt || '').replace(RE_VAR_LIVRE, (_, nome) => `{{${String(nome).toLowerCase()}}}`);
}

export function extrairVariaveis(corpoPrompt, declaradas = []) {
  const ordem = [];
  const vistos = new Set();
  const add = (v) => {
    const k = String(v || '').trim();
    if (!k || !RE_VAR_NOME.test(k) || vistos.has(k) || ordem.length >= 32) return;
    vistos.add(k);
    ordem.push(k);
  };
  if (Array.isArray(declaradas)) for (const v of declaradas) add(v);
  const texto = String(corpoPrompt || '');
  RE_VAR.lastIndex = 0;
  for (const m of texto.matchAll(RE_VAR)) add(m[1]);
  return ordem;
}

export function substituirVariaveis(corpoPrompt, valores = {}) {
  const texto = String(corpoPrompt || '');
  return texto.replace(RE_VAR, (_, nome) => (
    Object.hasOwn(valores, nome) && valores[nome] !== undefined && String(valores[nome]).trim() !== ''
      ? String(valores[nome])
      : `{{${nome}}}`
  ));
}

/** Fallback honesto quando uma ideia customizada não declara blocos `incluido`. */
export function sintetizarIncluido(item) {
  const lista = Array.isArray(item && item.incluido) ? item.incluido.filter((x) => x && (x.titulo || x.descricao)) : [];
  if (lista.length) return lista.slice(0, 4);
  const tipo = txt(item && item.tipo, 'pedido');
  if (tipo === 'rotina') {
    const rot = item && item.frequencia_sugerida && item.frequencia_sugerida.rotulo ? ` (${txt(item.frequencia_sugerida.rotulo)})` : '';
    return [{ tipo: 'tarefa_recorrente', titulo: 'Tarefa recorrente', descricao: `Execução periódica na Agenda${rot} após sua confirmação.` }];
  }
  if (tipo === 'agendamento') {
    const rot = item && item.frequencia_sugerida && item.frequencia_sugerida.rotulo ? ` (${txt(item.frequencia_sugerida.rotulo)})` : '';
    return [{ tipo: 'agendamento', titulo: 'Agendamento', descricao: `Disparo programado na hora escolhida${rot}, com revisão antes de confirmar.` }];
  }
  return [{ tipo: 'tarefa', titulo: 'Pedido pronto', descricao: 'Insere o roteiro no rascunho da Caixa para você revisar antes de mandar.' }];
}

function textoSeguro(valor, fallback = '', tag = 'span') {
  const el = h(tag);
  revelarEm(el, txt(valor, fallback));
  return el;
}

function rotuloVariavel(chave) {
  return String(chave || '').replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase());
}

function rotuloRequisito(chave) {
  return Object.hasOwn(ROTULOS_REQUISITO, chave) ? ROTULOS_REQUISITO[chave] : txt(chave);
}

function ehPessoa() {
  return !!(estado.eu && (!estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa'));
}

function areaEhEditavel(a) {
  if (!a || !a.id) return false;
  if (a.arquivada === true) return false;
  if (a.somente_leitura === true) return false;
  if (a.papel === 'somente_leitura' || a.papel_area === 'somente_leitura') return false;
  return true;
}

/**
 * C-B3: devolve a área ativa se ela permitir escrita, ou outra área ativa editável
 * (preferindo a padrão 'trabalho'), ou '' quando nenhuma área permite escrita.
 */
export function areaEditavelParaAcao() {
  if (!logado() || ehSoApps() || !ehPessoa()) return '';
  const lista = Array.isArray(estado.areas) ? estado.areas : [];
  if (!lista.length) return podeEscrever() ? (estado.areaAtiva || 'trabalho') : '';
  const ativa = lista.find((a) => a && a.id === estado.areaAtiva);
  if (areaEhEditavel(ativa)) return ativa.id;
  const padrao = lista.find((a) => a && a.id === 'trabalho' && areaEhEditavel(a));
  if (padrao) return padrao.id;
  const primeira = lista.find(areaEhEditavel);
  return primeira ? primeira.id : '';
}

function podeEscreverEmpresa() {
  return podeEscrever() && ehPessoa();
}

function podeEscreverPessoal() {
  return logado() && !ehSoApps() && ehPessoa();
}

function podeEscreverItem(it) {
  return it && it.esfera === 'pessoal' ? podeEscreverPessoal() : podeEscreverEmpresa();
}

function podeAgendarItem(it) {
  if (!it) return false;
  return it.esfera === 'pessoal'
    ? (podeEscreverPessoal() && Boolean(areaEditavelParaAcao()))
    : podeEscreverEmpresa();
}

function areaParaItem(it) {
  return it && it.esfera === 'pessoal' ? undefined : (estado.areaAtiva || 'trabalho');
}

function proximaDataLocal(cron, fuso) {
  const d = new Date(Date.now() + 3600e3);
  const c = txt(cron).trim().split(/\s+/);
  if (c.length === 5 && /^\d+$/.test(c[0]) && /^\d+$/.test(c[1])) {
    const mi = Number(c[0]);
    const ho = Number(c[1]);
    if (ho >= 0 && ho <= 23 && mi >= 0 && mi <= 59) {
      const cand = new Date();
      cand.setSeconds(0, 0);
      cand.setHours(ho, mi, 0, 0);
      if (cand.getTime() <= Date.now() + 60e3) cand.setDate(cand.getDate() + 1);
      return formatarDatetimeLocal(cand);
    }
  }
  d.setMinutes(0, 0, 0);
  return formatarDatetimeLocal(d);
}

function formatarDatetimeLocal(d) {
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

function escolherRepeticaoPadrao(freq) {
  const m = Number(freq && freq.intervalo_minutos);
  if (m === 60 || m === 1440 || m === 10080) return String(m);
  if (m > 0 && m <= 120) return '60';
  if (m > 120 && m <= 2880) return '1440';
  if (m > 2880) return '10080';
  return '1440';
}

function fusoEmpresa() {
  return (estado.empresa && estado.empresa.fuso)
    || (typeof Intl !== 'undefined' ? Intl.DateTimeFormat().resolvedOptions().timeZone : '')
    || 'America/Sao_Paulo';
}

function textoComOcultos(item) {
  const campos = [
    item.titulo,
    item.descricao,
    item.como_funciona,
    item.motivo_personalizacao,
    item.corpo_prompt,
    ...(Array.isArray(item.incluido) ? item.incluido.flatMap((b) => [b && b.titulo, b && b.descricao]) : []),
  ];
  return campos.reduce((acc, s) => acc + contarOcultos(txt(s)), 0);
}

function fecharMenusAbertos(exceto = null) {
  if (typeof document === 'undefined') return;
  for (const d of document.querySelectorAll('details.id-menu[open]')) {
    if (d !== exceto) d.open = false;
  }
}

function criarMenuDetalhes(rotulo, itens, extraClasse = '') {
  const validos = itens.filter(Boolean);
  const d = h(`details.id-menu${extraClasse ? `.${extraClasse}` : ''}`);
  const sum = h('summary', { 'aria-label': rotulo, title: rotulo }, icone('mais'));
  const lista = h('div.id-menu-lista', { role: 'menu' });
  for (const [texto, fn, perigo, acao] of validos) {
    const b = h(`button.id-menu-item${perigo ? '.perigo' : ''}`, {
      type: 'button',
      role: 'menuitem',
      'data-acao': acao || undefined,
    }, texto);
    b.addEventListener('click', (e) => {
      e.stopPropagation();
      d.open = false;
      fn();
    });
    lista.append(b);
  }
  d.addEventListener('toggle', () => {
    if (d.open) fecharMenusAbertos(d);
  });
  d.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && d.open) {
      e.preventDefault();
      e.stopPropagation();
      d.open = false;
      sum.focus();
    }
  });
  d.append(sum, lista);
  return d;
}

async function copiarTexto(texto, msg = 'Prompt copiado.') {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(String(texto));
      avisar(msg);
      return true;
    }
  } catch { /* fallback abaixo */ }
  avisar('Selecione e copie o texto exibido.');
  return false;
}

function avisarComBotao(mensagem, rotuloBt, aoClicar, erro = false, duracaoMs = 8000) {
  const caixa = typeof document !== 'undefined' ? document.getElementById('avisos') : null;
  if (!caixa) return avisar(mensagem, erro);
  let fechado = false;
  const remover = () => {
    if (fechado) return;
    fechado = true;
    item.classList.add('saindo');
    if (typeof item.animate === 'function' && !reduzido()) {
      animarSaida(item, true, { duracao: 140 });
    } else {
      item.remove();
    }
  };
  const tmr = setTimeout(remover, duracaoMs);
  const bt = botao(rotuloBt, { classe: 'fantasma pequeno aviso-bt' }, () => {
    clearTimeout(tmr);
    remover();
    aoClicar();
  });
  const item = h(`div.aviso-flutua${erro ? '.erro' : ''}`, { role: 'status' }, `${mensagem} `, bt);
  caixa.append(item);
}

function fecharDialogoSuave(dlg) {
  if (!dlg || (!dlg.open && !dlg.hasAttribute('open'))) return;
  if (dlg.dataset && dlg.dataset.fechando === '1') return;
  if (typeof dlg.animate !== 'function' || reduzido()) {
    dlg.close();
    return;
  }
  if (dlg.dataset) dlg.dataset.fechando = '1';
  dlg.classList.add('saindo');
  animarSaida(dlg, () => {
    dlg.classList.remove('saindo');
    if (dlg.dataset) delete dlg.dataset.fechando;
    if (dlg.open || dlg.hasAttribute('open')) dlg.close();
  }, { duracao: 150, escala: 0.99 });
}

// ---------- Vista principal ----------

export class VistaIdeias {
  constructor(raiz, { aoNovoPedido } = {}) {
    garantirCssIdeias();
    this.raiz = raiz;
    this.aoNovoPedido = aoNovoPedido || null;
    this.subvista = 'empresa';
    this.subvistaEscolhidaManual = false;
    this.filtroTipo = 'todos';
    this.filtroCategoria = '';
    this.busca = '';
    this.mostrarDispensadas = false;
    this.gerDados = estado.geracaoArea;
    this.situacao = 'ocioso'; // ocioso | carregando | ok | indisponivel | erro
    this.erro = null;
    this.itens = [];
    this.categorias = CATEGORIAS_PADRAO;
    this.contadores = { para_voce: 0, empresa: 0, pessoal: 0, instaladas: 0 };
    this.ultimaRodada = null;
    this.tmrSse = null;
    this.tmrBusca = null;
    this.seqCarga = 0;
    this.renderPendente = false;

    this.abasMap = new Map();
    this.segMap = new Map();
    this.montarCasca();
    this.ligarEventos();
  }

  montarCasca() {
    this.btNova = botao('Nova ideia', { classe: 'pequeno', icone: 'novo', 'data-acao': 'nova-ideia' }, () => this.abrirFormularioIdeia(null));
    this.btBrainCab = botao('Fazer brainstorming', { classe: 'primario pequeno', 'data-acao': 'brainstorming-cab' }, () => this.abrirDialogoBrainstorming());

    const barraAbas = h('div.sub-abas.id-abas', { role: 'tablist', 'aria-label': 'Seções de Ideias' },
      ABAS_IDEIAS.map(([id, rot]) => {
        const cont = h('span.sub-cont', { hidden: true }, '0');
        const bt = h('button.sub-aba', {
          type: 'button',
          role: 'tab',
          'aria-selected': id === this.subvista ? 'true' : 'false',
          'data-subvista': id,
        }, rot, ' ', cont);
        bt.addEventListener('click', () => {
          this.subvistaEscolhidaManual = true;
          this.definirSubvista(id);
        });
        bt.addEventListener('keydown', (e) => {
          if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
          const ids = ABAS_IDEIAS.map((x) => x[0]);
          const i = ids.indexOf(id);
          const prox = ids[(i + (e.key === 'ArrowRight' ? 1 : ids.length - 1)) % ids.length];
          e.preventDefault();
          this.subvistaEscolhidaManual = true;
          this.definirSubvista(prox);
          const alvo = this.abasMap.get(prox);
          if (alvo) alvo.bt.focus();
        });
        this.abasMap.set(id, { bt, cont });
        return bt;
      }),
    );

    this.campoBusca = h('input.campo.id-busca', {
      type: 'search',
      placeholder: 'Buscar ideia, rotina ou categoria…',
      'aria-label': 'Buscar ideias e rotinas',
      autocomplete: 'off',
    });
    this.campoBusca.addEventListener('input', () => {
      clearTimeout(this.tmrBusca);
      this.tmrBusca = setTimeout(() => {
        this.busca = normalizarBusca(this.campoBusca.value);
        this.renderConteudo();
      }, 120);
    });

    const seg = h('div.id-seg', { role: 'radiogroup', 'aria-label': 'Filtrar por tipo' },
      FILTROS_TIPO.map(([id, rot]) => {
        const cont = h('span.id-seg-n.num', '0');
        const bt = h('button.id-seg-op', {
          type: 'button',
          role: 'radio',
          'aria-checked': id === this.filtroTipo ? 'true' : 'false',
          'data-filtro-tipo': id,
        }, rot, cont);
        bt.addEventListener('click', () => {
          this.filtroTipo = id;
          for (const [k, o] of this.segMap) o.bt.setAttribute('aria-checked', k === id ? 'true' : 'false');
          this.renderConteudo();
        });
        this.segMap.set(id, { bt, cont });
        return bt;
      }),
    );

    this.elBanner = h('div');
    this.elCatChips = h('div');
    this.elBarraInfo = h('div');
    this.elCorpo = h('div');

    limpar(this.raiz,
      h('div.id-fluxo',
        h('div.vista-cab',
          h('h1', 'Ideias'),
          h('div.id-cab-acoes', this.btNova, this.btBrainCab),
        ),
        barraAbas,
        this.elBanner,
        h('div.id-filtros', this.campoBusca, seg),
        this.elCatChips,
        this.elBarraInfo,
        this.elCorpo,
      ),
    );
  }

  ligarEventos() {
    if (typeof document !== 'undefined') {
      document.addEventListener('pointerdown', (e) => {
        if (!e.target || typeof e.target.closest !== 'function' || !e.target.closest('details.id-menu')) {
          fecharMenusAbertos();
        }
      });
    }
    this.raiz.addEventListener('toggle', () => {
      if (this.renderPendente && !this.raiz.querySelector('details.id-menu[open]')) {
        this.renderPendente = false;
        this.renderConteudo();
      }
    }, true);

    ouvir('n4t-evento', (ev) => {
      if (!ev || (ev.nome !== 'ideia.alterada' && ev.nome !== 'ideia.brainstorming')) return;
      if (ehSoApps() || !logado()) return;
      const ehBrain = ev.nome === 'ideia.brainstorming';
      clearTimeout(this.tmrSse);
      this.tmrSse = setTimeout(() => {
        this.tmrSse = null;
        this.carregar(true, { silencioso: true, notificarBrainstorming: ehBrain });
      }, 300);
    });

    ouvir('ideias-recarregar', () => this.carregar(true));
    ouvir('ideias-acao-pendente', () => {
      if (this.situacao === 'ok') this.consumirAcaoPendente();
      else if (logado() && !ehSoApps()) this.carregar(true);
    });
    ouvir('agenda-evento', () => {
      if (this.situacao === 'ok' && vistaVisivel(this.raiz)) this.carregar(true, { silencioso: true });
    });
    ouvir('fluxo-aberto', () => {
      if (this.situacao === 'ok' && vistaVisivel(this.raiz)) this.carregar(true, { silencioso: true });
    });

    // PS-C2: troca de área zera dados anteriores e recarrega só se visível.
    ouvir('area-trocada', () => {
      this.zerar(false);
      if (vistaVisivel(this.raiz) && !ehSoApps()) this.carregar(true);
    });
    // W-95: sair / 401 apaga tudo imediatamente.
    ouvir('estado-limpo', () => this.zerar(true));
  }

  zerar(limparFiltros = true) {
    clearTimeout(this.tmrSse);
    clearTimeout(this.tmrBusca);
    this.tmrSse = null;
    this.tmrBusca = null;
    this.gerDados = estado.geracaoArea;
    this.seqCarga += 1;
    this.situacao = 'ocioso';
    this.erro = null;
    this.itens = [];
    this.categorias = CATEGORIAS_PADRAO;
    this.contadores = { para_voce: 0, empresa: 0, pessoal: 0, instaladas: 0 };
    this.ultimaRodada = null;
    if (limparFiltros) {
      this.busca = '';
      this.filtroTipo = 'todos';
      this.filtroCategoria = '';
      this.mostrarDispensadas = false;
      this.subvistaEscolhidaManual = false;
      if (this.campoBusca) this.campoBusca.value = '';
      for (const [k, o] of this.segMap) {
        o.bt.setAttribute('aria-checked', k === 'todos' ? 'true' : 'false');
        o.cont.textContent = '0';
      }
      for (const [, o] of this.abasMap) {
        o.cont.textContent = '0';
        o.cont.hidden = true;
      }
    }
    limpar(this.elBanner);
    limpar(this.elCatChips);
    limpar(this.elBarraInfo);
    limpar(this.elCorpo);
  }

  definirSubvista(sub, automatica = false) {
    const normal = sub === 'para_voce' ? 'para-voce' : sub;
    const alvo = ABAS_IDEIAS.some((x) => x[0] === normal) ? normal : 'empresa';
    if (!automatica) this.subvistaEscolhidaManual = true;
    if (this.subvista !== alvo) this.filtroCategoria = '';
    this.subvista = alvo;
    estado.subvista.ideias = alvo;
    for (const [k, o] of this.abasMap) {
      o.bt.setAttribute('aria-selected', k === alvo ? 'true' : 'false');
    }
    if (typeof history !== 'undefined' && typeof location !== 'undefined' && estado.vista === 'ideias' && !estado.sessaoAberta) {
      const url = `/ideias/${alvo}`;
      if (location.pathname !== url) history.replaceState(null, '', url);
    }
    if (this.situacao === 'ocioso') this.carregar(false);
    else this.renderConteudo();
  }

  render() {
    if (ehSoApps() || !logado()) {
      this.zerar(true);
      return;
    }
    if (this.gerDados !== estado.geracaoArea) this.zerar(false);
    if (this.situacao === 'ocioso') {
      this.carregar(false);
      return;
    }
    this.renderConteudo();
  }

  async carregar(forcar = false, { silencioso = false, notificarBrainstorming = false } = {}) {
    if (!logado() || ehSoApps()) return;
    if (this.gerDados !== estado.geracaoArea) this.zerar(false);
    if (!forcar && (this.situacao === 'carregando' || this.situacao === 'ok')) return;
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;
    const seq = ++this.seqCarga;
    const tinhaDados = this.itens.length > 0;
    if (!tinhaDados) {
      this.situacao = 'carregando';
      this.renderConteudo();
    }
    try {
      const q = new URLSearchParams({ esfera: 'todas', limite: '200', incluir_dispensadas: '1' });
      if (area) q.set('area', area);
      const { dados } = await chamar(`/api/v1/ideias?${q.toString()}`, { sinal: sinalAreaAtual() });
      if (!geracaoValida(ger, area) || seq !== this.seqCarga) return;
      const antesParaVoce = this.itens.filter((x) => x && x.origem === 'brainstorming' && x.estado_efetivo !== 'dispensada').length;
      this.itens = Array.isArray(dados.itens) ? dados.itens : [];
      if (Array.isArray(dados.categorias) && dados.categorias.length) {
        this.categorias = dados.categorias.map((c) => ({ ...c, tom: c.tom || tomDaCategoria(c.id) }));
      } else {
        this.categorias = CATEGORIAS_PADRAO;
      }
      if (dados.contadores && typeof dados.contadores === 'object') this.contadores = dados.contadores;
      this.ultimaRodada = dados.ultima_rodada || null;
      this.situacao = 'ok';
      this.erro = null;

      const depoisParaVoce = this.itens.filter((x) => x && x.origem === 'brainstorming' && x.estado_efetivo !== 'dispensada').length;
      const semSubRota = typeof location === 'undefined' || location.pathname === '/ideias' || location.pathname === '/orq/ideias';
      if (!this.subvistaEscolhidaManual && !tinhaDados && depoisParaVoce > 0 && estado.subvista.ideias === 'empresa' && semSubRota) {
        this.subvista = 'para-voce';
        for (const [k, o] of this.abasMap) o.bt.setAttribute('aria-selected', k === 'para-voce' ? 'true' : 'false');
      }
      if (notificarBrainstorming && depoisParaVoce > antesParaVoce && this.subvista !== 'para-voce') {
        avisarComBotao('Novas ideias personalizadas prontas em Para você.', 'Ver agora', () => {
          this.subvistaEscolhidaManual = true;
          this.definirSubvista('para-voce');
        });
      }
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!geracaoValida(ger, area) || seq !== this.seqCarga) return;
      if (tinhaDados && silencioso) return;
      this.situacao = ehIndisponivel(e) ? 'indisponivel' : 'erro';
      this.erro = e;
    }
    // Não desmonta um menu "..." aberto no meio do toque por causa de eco SSE silencioso.
    if (silencioso && this.raiz.querySelector('details.id-menu[open]')) {
      this.renderPendente = true;
      return;
    }
    this.renderPendente = false;
    this.renderConteudo();
    if (this.situacao === 'ok') this.consumirAcaoPendente();
  }

  consumirAcaoPendente() {
    const pend = estado.ideiaPendente;
    if (!pend || typeof pend !== 'object') return;
    estado.ideiaPendente = null;
    if (pend.acao === 'brainstorming') {
      this.abrirDialogoBrainstorming({
        esfera: pend.esfera || 'empresa',
        foco: txt(pend.foco),
      });
      return;
    }
    if (pend.acao === 'instalar' && pend.id) {
      const alvo = this.itens.find((x) => x && (x.id === pend.id || x.slug === pend.id));
      if (!alvo) return;
      if (alvo.tipo === 'rotina' || alvo.tipo === 'agendamento') {
        if (podeAgendarItem(alvo)) this.abrirConfirmacaoAgenda(alvo, { reconfigurar: Boolean(alvo.instalada) });
        else this.abrirDetalhes(alvo);
      } else {
        this.abrirDetalhes(alvo);
      }
    }
  }

  itensDaAba(aba = this.subvista) {
    return this.itens.filter((it) => {
      if (!it) return false;
      const disp = it.estado_efetivo === 'dispensada';
      if (disp && !this.mostrarDispensadas) return false;
      if (aba === 'para-voce') return it.origem === 'brainstorming';
      if (aba === 'empresa') return it.esfera === 'empresa' && it.origem !== 'brainstorming';
      if (aba === 'pessoal') return it.esfera === 'pessoal' && it.origem !== 'brainstorming';
      return true;
    });
  }

  passaFiltroTipo(it, filtro = this.filtroTipo) {
    if (filtro === 'pedidos') return it.tipo === 'pedido';
    if (filtro === 'agendamentos') return it.tipo === 'agendamento' || it.tipo === 'rotina';
    if (filtro === 'instalados') return Boolean(it.instalada || it.estado_efetivo === 'instalada');
    return true;
  }

  passaBusca(it) {
    if (!this.busca) return true;
    const cat = this.categorias.find((c) => c.id === it.categoria);
    const bloco = [
      it.titulo,
      it.descricao,
      it.como_funciona,
      it.motivo_personalizacao,
      it.categoria,
      cat && cat.nome,
      ...(Array.isArray(it.requisitos) ? it.requisitos.map(rotuloRequisito) : []),
    ].map(txt).join(' ');
    return normalizarBusca(bloco).includes(this.busca);
  }

  atualizarContadores() {
    const ativos = this.itens.filter((x) => x && x.estado_efetivo !== 'dispensada');
    const cAba = {
      'para-voce': ativos.filter((x) => x.origem === 'brainstorming').length,
      empresa: ativos.filter((x) => x.esfera === 'empresa' && x.origem !== 'brainstorming').length,
      pessoal: ativos.filter((x) => x.esfera === 'pessoal' && x.origem !== 'brainstorming').length,
    };
    for (const [k, o] of this.abasMap) {
      const n = cAba[k] || 0;
      o.cont.textContent = String(n);
      o.cont.hidden = n === 0 && k !== 'para-voce' ? true : n === 0;
    }

    const baseAba = this.itensDaAba(this.subvista);
    for (const [k, o] of this.segMap) {
      o.cont.textContent = String(baseAba.filter((it) => this.passaFiltroTipo(it, k)).length);
    }
  }

  renderBanner() {
    const podeEmp = podeEscreverEmpresa();
    const podePes = podeEscreverPessoal();
    const areaAcao = areaEditavelParaAcao();
    const podeBrain = Boolean(areaAcao);
    const podeNaAba = this.subvista === 'pessoal' ? podePes : (this.subvista === 'para-voce' ? (podeEmp || podePes) : podeEmp);
    this.btNova.hidden = !(this.subvista === 'pessoal' ? podePes : (this.subvista === 'para-voce' ? (podeEmp || podePes) : podeEmp));
    const paraVoceItens = this.itens.filter((x) => x && x.origem === 'brainstorming' && x.estado_efetivo !== 'dispensada');
    const rodadaAtiva = Boolean(this.ultimaRodada && ['em_andamento', 'aberta', 'rodando'].includes(txt(this.ultimaRodada.estado)));
    const naParaVoce = this.subvista === 'para-voce';

    // Cabeçalho evita dois botões de brainstorming simultâneos quando o banner já traz a ação.
    this.btBrainCab.hidden = !podeNaAba || naParaVoce || rodadaAtiva;
    this.btBrainCab.disabled = !podeBrain;
    if (!podeBrain) this.btBrainCab.title = NOTA_CB3;
    else this.btBrainCab.removeAttribute('title');

    if (!naParaVoce && !rodadaAtiva) {
      limpar(this.elBanner);
      return;
    }

    if (rodadaAtiva) {
      const sid = resolverIdSessao(txt(this.ultimaRodada.sessao_id) || txt(this.ultimaRodada.conversa_id));
      limpar(this.elBanner, h('section.id-banner', { role: 'status', 'aria-label': 'Brainstorming em andamento', 'data-brainstorming': 'ativo' },
        h('span.id-ic.id-tom-marca', criarIconeIdeia('centelha')),
        h('div.id-banner-txt',
          h('div.id-banner-tit', 'Brainstorming em andamento'),
          h('p.id-banner-desc', 'O agente está analisando seu contexto e salvando sugestões aqui em Para você assim que ficar pronto.'),
        ),
        h('div.id-banner-acoes',
          sid ? botao('Abrir conversa', { classe: 'primario pequeno', 'data-acao': 'abrir-brainstorming' }, (e) => emitir('abrir-sessao', { sessao: sid, origem: e.currentTarget })) : null,
          botao('Atualizar', { classe: 'fantasma pequeno', icone: 'recarregar' }, () => this.carregar(true)),
        ),
      ));
      return;
    }

    if (naParaVoce && !paraVoceItens.length) {
      const btPrinc = botao('Fazer brainstorming pra mim', {
        classe: 'primario',
        'data-acao': 'brainstorming-principal',
        disabled: !podeBrain || undefined,
        title: !podeBrain ? NOTA_CB3 : undefined,
      }, () => this.abrirDialogoBrainstorming());
      limpar(this.elBanner, h('section.id-banner', { 'aria-label': 'Brainstorming personalizado', 'data-brainstorming': 'convite' },
        h('span.id-ic.id-tom-marca', criarIconeIdeia('centelha')),
        h('div.id-banner-txt',
          h('div.id-banner-tit', 'Monte uma lista sob medida com o agente'),
          h('p.id-banner-desc', 'O agente analisa sua empresa, áreas, rotinas ativas e histórico recente para sugerir pedidos e automações sob medida. Nada é ativado sem seu ok.'),
          podeNaAba && !podeBrain ? h('p.id-det-s24', { 'data-fronteira': 'C-B3' }, NOTA_CB3) : null,
        ),
        podeNaAba ? h('div.id-banner-acoes', btPrinc) : null,
      ));
      return;
    }

    if (naParaVoce && paraVoceItens.length) {
      limpar(this.elBanner);
      return;
    }

    limpar(this.elBanner);
  }

  renderConteudo() {
    this.atualizarContadores();
    this.renderBanner();

    if (this.situacao === 'carregando') {
      limpar(this.elCatChips);
      limpar(this.elBarraInfo);
      limpar(this.elCorpo, esqueleto(4));
      return;
    }
    if (this.situacao === 'indisponivel') {
      limpar(this.elCatChips);
      limpar(this.elBarraInfo);
      limpar(this.elCorpo, h('div.id-vazio', { role: 'status' },
        h('h2', 'Ideias aguardando integração'),
        h('p', 'A rota /api/v1/ideias ainda não está ligada neste servidor.'),
        botao('Tentar de novo', { classe: 'pequeno' }, () => this.carregar(true)),
      ));
      return;
    }
    if (this.situacao === 'erro') {
      limpar(this.elCatChips);
      limpar(this.elBarraInfo);
      limpar(this.elCorpo, h('div.id-faixa.erro', { role: 'alert' },
        h('span', `Não deu pra carregar as ideias: ${mensagemAmigavel(this.erro)}`),
        botao('Tentar de novo', { classe: 'pequeno' }, () => this.carregar(true)),
      ));
      return;
    }

    const baseAba = this.itensDaAba(this.subvista);
    const baseTipo = baseAba.filter((it) => this.passaFiltroTipo(it));
    const catsDisponiveis = [];
    const contagemCat = new Map();
    for (const it of baseTipo) {
      const cid = txt(it.categoria, 'outros');
      contagemCat.set(cid, (contagemCat.get(cid) || 0) + 1);
    }
    const catsOrdenadasBase = [...this.categorias].sort((a, b) => (a.ordem || 99) - (b.ordem || 99));
    for (const c of catsOrdenadasBase) {
      if (contagemCat.has(c.id)) catsDisponiveis.push(c);
    }
    for (const cid of contagemCat.keys()) {
      if (!catsDisponiveis.some((c) => c.id === cid)) catsDisponiveis.push({ id: cid, nome: cid });
    }
    if (this.filtroCategoria && !contagemCat.has(this.filtroCategoria)) this.filtroCategoria = '';
    if (!this.busca && catsDisponiveis.length >= 2) {
      const chip = (id, rot, qtd) => {
        const ativo = this.filtroCategoria === id;
        const bt = h('button.id-cat-chip', {
          type: 'button',
          'data-filtro-categoria': id,
          'aria-pressed': ativo ? 'true' : 'false',
        }, rot, h('span.id-seg-n.num', String(qtd)));
        bt.addEventListener('click', () => {
          this.filtroCategoria = this.filtroCategoria === id ? '' : id;
          this.renderConteudo();
        });
        return bt;
      };
      limpar(this.elCatChips, h('div.id-cat-chips', { role: 'group', 'aria-label': 'Filtrar por categoria' },
        chip('', 'Todas', baseTipo.length),
        catsDisponiveis.map((c) => chip(c.id, c.nome, contagemCat.get(c.id) || 0)),
      ));
    } else {
      limpar(this.elCatChips);
    }

    const dispensadasQtd = this.itens.filter((it) => {
      if (!it || it.estado_efetivo !== 'dispensada') return false;
      if (this.subvista === 'para-voce') return it.origem === 'brainstorming';
      if (this.subvista === 'empresa') return it.esfera === 'empresa' && it.origem !== 'brainstorming';
      return it.esfera === 'pessoal' && it.origem !== 'brainstorming';
    }).length;
    const visiveis = baseTipo.filter((it) => (!this.filtroCategoria || txt(it.categoria, 'outros') === this.filtroCategoria) && this.passaBusca(it));
    const filtrado = Boolean(this.busca || this.filtroTipo !== 'todos' || this.filtroCategoria);
    const paraVoceAtivos = this.subvista === 'para-voce'
      ? this.itens.filter((x) => x && x.origem === 'brainstorming' && x.estado_efetivo !== 'dispensada')
      : [];
    const rodadaAtiva = Boolean(this.ultimaRodada && ['em_andamento', 'aberta', 'rodando'].includes(txt(this.ultimaRodada.estado)));
    const podeBrain = Boolean(areaEditavelParaAcao());
    const podeNaAba = podeEscreverEmpresa() || podeEscreverPessoal();
    const mostrarAtuBrain = this.subvista === 'para-voce' && paraVoceAtivos.length > 0 && !rodadaAtiva && podeNaAba;

    if (filtrado || dispensadasQtd > 0 || mostrarAtuBrain) {
      const qd = mostrarAtuBrain && this.ultimaRodada && this.ultimaRodada.atualizado_em ? tempoRelativo(this.ultimaRodada.atualizado_em) : '';
      const infoTxt = filtrado
        ? `Mostrando ${visiveis.length} de ${baseAba.length} ideias`
        : (mostrarAtuBrain
          ? (qd ? `${visiveis.length} sugestão(ões) · atualizadas ${qd}` : `${visiveis.length} sugestão(ões) personalizadas`)
          : `${visiveis.length} ideias`);
      limpar(this.elBarraInfo, h('div.id-barra-info',
        h('span', infoTxt),
        h('div.id-cab-acoes',
          filtrado ? botao('Limpar filtros', { classe: 'fantasma pequeno' }, () => {
            this.busca = '';
            this.filtroTipo = 'todos';
            this.filtroCategoria = '';
            this.campoBusca.value = '';
            for (const [k, o] of this.segMap) o.bt.setAttribute('aria-checked', k === 'todos' ? 'true' : 'false');
            this.renderConteudo();
          }) : null,
          dispensadasQtd > 0 ? botao(this.mostrarDispensadas ? 'Ocultar dispensadas' : `Ver dispensadas (${dispensadasQtd})`, { classe: 'fantasma pequeno', 'data-acao': 'alternar-dispensadas' }, () => {
            this.mostrarDispensadas = !this.mostrarDispensadas;
            this.renderConteudo();
          }) : null,
          mostrarAtuBrain ? botao('Atualizar sugestões', {
            classe: 'pequeno',
            'data-acao': 'brainstorming-atualizar',
            disabled: !podeBrain || undefined,
            title: !podeBrain ? NOTA_CB3 : undefined,
          }, () => this.abrirDialogoBrainstorming()) : null,
        ),
      ));
    } else {
      limpar(this.elBarraInfo);
    }

    if (!visiveis.length) {
      if (filtrado) {
        limpar(this.elCorpo, h('div.id-vazio', { role: 'status' },
          h('h2', 'Nada encontrado com esse filtro'),
          h('p', 'Troque a busca ou limpe os filtros para ver as ideias disponíveis.'),
          botao('Limpar filtros', { classe: 'pequeno' }, () => {
            this.busca = '';
            this.filtroTipo = 'todos';
            this.filtroCategoria = '';
            this.campoBusca.value = '';
            for (const [k, o] of this.segMap) o.bt.setAttribute('aria-checked', k === 'todos' ? 'true' : 'false');
            this.renderConteudo();
          }),
        ));
      } else if (this.subvista === 'para-voce') {
        limpar(this.elCorpo, h('div.id-vazio', { role: 'status' },
          h('h2', 'Nenhuma sugestão personalizada ainda'),
          h('p', 'Clique em "Fazer brainstorming pra mim" acima ou explore as abas Empresa e Pessoal.'),
          botao('Explorar ideias da Empresa', { classe: 'pequeno' }, () => {
            this.subvistaEscolhidaManual = true;
            this.definirSubvista('empresa');
          }),
        ));
      } else {
        limpar(this.elCorpo, h('div.id-vazio', { role: 'status' },
          h('h2', 'Nenhuma ideia nesta seção'),
          h('p', 'Crie uma ideia própria ou rode o brainstorming personalizado com o agente.'),
          (this.subvista === 'pessoal' ? podeEscreverPessoal() : podeEscreverEmpresa())
            ? botao('Nova ideia', { classe: 'primario pequeno', icone: 'novo' }, () => this.abrirFormularioIdeia(null))
            : null,
        ));
      }
      return;
    }

    // Agrupa mantendo ordem oficial das categorias
    const porCat = new Map();
    for (const it of visiveis) {
      const cid = txt(it.categoria, 'outros');
      if (!porCat.has(cid)) porCat.set(cid, []);
      porCat.get(cid).push(it);
    }
    const catsOrdenadas = [...this.categorias].sort((a, b) => (a.ordem || 99) - (b.ordem || 99));
    const idsConhecidos = new Set(catsOrdenadas.map((c) => c.id));
    const grupos = [];
    for (const c of catsOrdenadas) {
      const lista = porCat.get(c.id);
      if (lista && lista.length) grupos.push(this.renderGrupo(c, lista));
    }
    for (const [cid, lista] of porCat) {
      if (idsConhecidos.has(cid)) continue;
      grupos.push(this.renderGrupo({ id: cid, nome: cid, tom: tomDaCategoria(cid) }, lista));
    }
    limpar(this.elCorpo, h('div.id-grupos', grupos));
  }

  renderGrupo(cat, lista) {
    return h('section.id-grupo', { 'data-categoria': cat.id, 'aria-label': cat.nome },
      h('h2.id-cat-tit', cat.nome),
      h('ul.id-lista', lista.map((it) => this.renderLinha(it, cat.tom || tomDaCategoria(cat.id)))),
    );
  }

  renderLinha(it, tom) {
    const instalada = Boolean(it.instalada || it.estado_efetivo === 'instalada');
    const dispensada = it.estado_efetivo === 'dispensada';
    const escreveCaixa = podeEscreverEmpresa();
    const selos = [];

    if (instalada) {
      selos.push(h('span.selo.ok', 'Instalado'));
    }
    if (it.tipo === 'rotina' || it.tipo === 'agendamento') {
      const rotFreq = it.frequencia_sugerida && it.frequencia_sugerida.rotulo ? ` · ${txt(it.frequencia_sugerida.rotulo)}` : '';
      selos.push(h('span.selo', `${it.tipo === 'rotina' ? 'Rotina' : 'Agendamento'}${rotFreq}`));
    }
    if (it.origem === 'customizada') {
      selos.push(h('span.selo.marca', 'Personalizada'));
    }
    if (dispensada) {
      selos.push(h('span.selo', 'Dispensada'));
    }
    const reqs = Array.isArray(it.requisitos_status) && it.requisitos_status.length
      ? it.requisitos_status
      : (Array.isArray(it.requisitos) ? it.requisitos.map((chave) => ({ chave, satisfeito: true })) : []);
    if (reqs.length && selos.length < 3) {
      const faltando = reqs.find((r) => r && r.satisfeito === false);
      const alvoReq = faltando || reqs[0];
      if (alvoReq && alvoReq.chave) {
        selos.push(h(`span.selo${faltando ? '.vez' : ''}`, `Usa: ${rotuloRequisito(alvoReq.chave)}`));
      }
    }

    const corpo = h('button.id-corpo', {
      type: 'button',
      'data-abrir-detalhe': txt(it.id),
    },
      textoSeguro(it.titulo, 'Ideia sem título', 'strong.id-tit'),
      it.descricao ? textoSeguro(it.descricao, '', 'p.id-desc') : null,
      this.subvista === 'para-voce' && it.motivo_personalizacao
        ? h('p.id-motivo', h('strong', 'Sugerida porque: '), textoSeguro(it.motivo_personalizacao))
        : null,
      selos.length ? h('div.id-meta', selos) : null,
    );
    corpo.addEventListener('click', () => this.abrirDetalhe(it));

    const acaoRapida = instalada
      ? botao(this.temVinculoAgenda(it) ? 'Ver na Agenda' : 'Usar', { classe: 'fantasma pequeno id-rapida', 'data-acao': 'ideia-rapida' }, () => {
        if (this.temVinculoAgenda(it)) this.irParaAgendaDaIdeia(it);
        else this.usarAgora(it);
      })
      : botao(it.tipo === 'pedido' ? (escreveCaixa ? 'Usar' : 'Copiar') : 'Instalar', { classe: 'fantasma pequeno id-rapida', 'data-acao': 'ideia-rapida' }, () => {
        if (it.tipo === 'pedido') this.usarAgora(it);
        else this.abrirDetalhe(it);
      });

    const podeDispensarRapido = this.subvista === 'para-voce'
      && !dispensada
      && podeEscreverItem(it)
      && !(it.acoes_permitidas && it.acoes_permitidas.dispensar === false);
    const btDispRapido = podeDispensarRapido
      ? h('button.botao.fantasma.pequeno.id-dispensar-rapida', {
        type: 'button',
        'data-acao': 'dispensar-rapida',
        'aria-label': `Dispensar ${txt(it.titulo, 'ideia')}`,
        title: 'Dispensar',
      }, icone('fechar'))
      : null;
    if (btDispRapido) {
      btDispRapido.addEventListener('click', (e) => {
        e.stopPropagation();
        this.dispensarIdeia(it);
      });
    }

    const menu = criarMenuDetalhes(`Mais ações para ${txt(it.titulo)}`, this.itensMenuDaIdeia(it));

    return h('li.id-linha', {
      'data-ideia-id': txt(it.id),
      'data-instalada': instalada ? '1' : '0',
      classe: dispensada ? 'dispensada' : '',
    },
      h(`span.id-ic.id-tom-${tom}`, criarIconeIdeia(txt(it.icone, 'centelha'))),
      corpo,
      h('div.id-acoes', acaoRapida, btDispRapido, menu),
    );
  }

  temVinculoAgenda(it) {
    const vincs = Array.isArray(it && it.vinculos) ? it.vinculos : [];
    return vincs.some((v) => v && (v.tipo === 'agendado' || v.tipo === 'rotina_so' || v.tipo === 'agenda_item'));
  }

  irParaAgendaDaIdeia(it) {
    const vincs = Array.isArray(it && it.vinculos) ? it.vinculos : [];
    const ehRotina = vincs.some((v) => v && (v.tipo === 'rotina_so' || v.tipo === 'agenda_item')) || it.tipo === 'rotina';
    emitir('navegar', { vista: 'agenda', subvista: ehRotina ? 'rotinas' : 'agendados' });
  }

  itensMenuDaIdeia(it, dlgAtual = null) {
    const instalada = Boolean(it.instalada || it.estado_efetivo === 'instalada');
    const dispensada = it.estado_efetivo === 'dispensada';
    const escreve = podeEscreverItem(it);
    const podeAg = podeAgendarItem(it);
    const escreveCaixa = podeEscreverEmpresa();
    const fechar = () => { if (dlgAtual && dlgAtual.open) dlgAtual.close(); };

    const perm = (chave, padrao = true) => (
      it && it.acoes_permitidas && typeof it.acoes_permitidas[chave] === 'boolean'
        ? it.acoes_permitidas[chave]
        : padrao
    );

    return [
      perm('usar_agora') ? [escreveCaixa ? 'Usar agora na Caixa' : 'Copiar prompt', () => { fechar(); this.usarAgora(it); }, false, 'usar-agora'] : null,
      escreve && it.tipo === 'pedido' && !instalada && perm('instalar') ? ['Salvar na paleta /', () => this.instalarPedidoNaPaleta(it, dlgAtual), false, 'instalar-paleta'] : null,
      podeAg && perm('agendar') && (it.tipo === 'agendamento' || it.tipo === 'rotina')
        ? [instalada ? 'Configurar outro horário' : 'Configurar agenda', () => { fechar(); this.abrirConfirmacaoAgenda(it, { reconfigurar: instalada }); }, false, 'configurar-agenda']
        : (podeAg && perm('agendar') ? ['Agendar pedido', () => { fechar(); this.abrirConfirmacaoAgenda(it); }, false, 'agendar-pedido'] : null),
      instalada && this.temVinculoAgenda(it) ? ['Abrir na Agenda', () => { fechar(); this.irParaAgendaDaIdeia(it); }, false, 'abrir-agenda'] : null,
      ['Ver e editar prompt', () => { fechar(); this.abrirPromptCompleto(it); }, false, 'ver-prompt'],
      escreve && instalada && perm('desinstalar') ? ['Desinstalar', () => this.desinstalarIdeia(it, dlgAtual), true, 'desinstalar'] : null,
      escreve && !dispensada && perm('dispensar') ? ['Dispensar', () => this.dispensarIdeia(it, dlgAtual), false, 'dispensar'] : null,
      escreve && dispensada ? ['Restaurar ideia', () => this.restaurarIdeia(it, dlgAtual), false, 'restaurar'] : null,
      escreve && it.removivel ? ['Apagar ideia', () => this.apagarIdeia(it, dlgAtual), true, 'apagar'] : null,
    ];
  }

  // ---------- Drawer / Modal de detalhe da Ideia (2º print do Muse) ----------

  abrirDetalhe(it) {
    const atual = this.itens.find((x) => x && x.id === it.id) || it;
    const instalada = Boolean(atual.instalada || atual.estado_efetivo === 'instalada');
    const podeAg = podeAgendarItem(atual);
    const bloqueioCb3 = !instalada && atual.tipo !== 'pedido' && atual.esfera === 'pessoal' && podeEscreverPessoal() && !areaEditavelParaAcao();
    const escreveCaixa = podeEscreverEmpresa();
    const ocultos = textoComOcultos(atual);
    const blocos = sintetizarIncluido(atual);
    const reqs = Array.isArray(atual.requisitos_status) && atual.requisitos_status.length
      ? atual.requisitos_status
      : (Array.isArray(atual.requisitos) ? atual.requisitos.map((chave) => ({ chave, satisfeito: true })) : []);

    let dlg = null;

    const listaIncluidos = h('ul.id-inc-lista', blocos.map((b) => {
      const chaveIc = ICONE_BLOCO_INCLUIDO[txt(b.tipo)] || 'doc';
      return h('li.id-inc-item',
        h('span.id-inc-ic', criarIconeIdeia(chaveIc)),
        h('div.id-inc-corpo',
          h('div.id-inc-tit',
            textoSeguro(b.titulo, 'Incluído'),
            b.pede_aprovacao ? h('span.selo.vez', 'Pede aprovação') : null,
          ),
          b.descricao ? textoSeguro(b.descricao, '', 'p.id-inc-desc') : null,
        ),
      );
    }));

    const textoComo = txt(atual.como_funciona) || (
      atual.tipo === 'rotina'
        ? 'Depois da sua confirmação de horário e prompt, a rotina passa a rodar na Agenda e entrega o resumo sem executar ações externas sem seu ok.'
        : atual.tipo === 'agendamento'
          ? 'Você escolhe o horário, revisa o texto do pedido e acompanha o resultado na Agenda.'
          : 'O texto entra pronto no rascunho da Caixa para você revisar antes de mandar.'
    );

    const corpo = h('div.id-det-corpo',
      ocultos > 0 ? h('div.id-faixa.vez', { role: 'note', 'data-m73': String(ocultos) },
        icone('olho'),
        h('span', `${ocultos} caractere${ocultos > 1 ? 's' : ''} oculto${ocultos > 1 ? 's' : ''} ou de direção revelado${ocultos > 1 ? 's' : ''} como U+XXXX. Confira antes de usar ou instalar.`),
      ) : null,
      bloqueioCb3 ? h('div.id-faixa.vez', { role: 'note', 'data-fronteira': 'C-B3' },
        icone('cadeado'),
        h('span', NOTA_CB3),
      ) : null,
      atual.descricao ? textoSeguro(atual.descricao, '', 'p.id-det-sub') : null,
      atual.motivo_personalizacao
        ? h('p.id-motivo', h('strong', 'Sugerida porque: '), textoSeguro(atual.motivo_personalizacao))
        : null,
      h('section.id-det-sec', { 'aria-label': 'O que está incluído' },
        h('h3', 'O que está incluído'),
        listaIncluidos,
      ),
      h('section.id-det-sec', { 'aria-label': 'Como funciona' },
        h('h3', 'Como funciona'),
        textoSeguro(textoComo, '', 'p.id-det-como'),
        reqs.length ? h('div.id-det-reqs', reqs.map((r) => h(`span.selo${r.satisfeito === false ? '.vez' : ''}`,
          `${rotuloRequisito(r.chave)}${r.satisfeito === false ? ' · conectar' : ''}`))) : null,
        atual.tipo === 'rotina' || atual.tipo === 'agendamento'
          ? h('p.id-det-s24', 'Rotinas e agendamentos nunca aprovam gasto, deploy ou envio externo sem sua confirmação humana (S-24).')
          : null,
      ),
    );

    const btPrincipal = h(`button.botao.id-det-cta${instalada ? '.instalada' : '.primario'}`, {
      type: 'button',
      'data-acao': instalada ? 'detalhe-instalada' : atual.tipo === 'pedido' ? 'detalhe-usar' : 'detalhe-instalar',
    });

    if (instalada) {
      btPrincipal.append(criarIconeIdeia('check'), document.createTextNode('Instalado'));
      btPrincipal.setAttribute('aria-label', this.temVinculoAgenda(atual) ? 'Instalado — abrir na Agenda' : 'Instalado — usar agora na Caixa');
      btPrincipal.addEventListener('click', () => {
        if (dlg && dlg.open) dlg.close();
        if (this.temVinculoAgenda(atual)) this.irParaAgendaDaIdeia(atual);
        else this.usarAgora(atual);
      });
    } else if (atual.tipo === 'pedido') {
      btPrincipal.textContent = escreveCaixa ? 'Usar agora' : 'Copiar prompt';
      btPrincipal.addEventListener('click', () => {
        if (dlg && dlg.open) dlg.close();
        this.usarAgora(atual);
      });
    } else {
      btPrincipal.textContent = 'Instalar';
      if (!podeAg) {
        btPrincipal.disabled = true;
        if (bloqueioCb3) btPrincipal.title = NOTA_CB3;
      }
      btPrincipal.addEventListener('click', () => {
        if (dlg && dlg.open) dlg.close();
        this.abrirConfirmacaoAgenda(atual);
      });
    }

    const menuRodape = criarMenuDetalhes('Mais opções da ideia', this.itensMenuDaIdeia(atual, null), 'id-det-menu');

    dlg = abrirDialogo({
      titulo: txt(atual.titulo, 'Detalhes da ideia'),
      classe: 'id-detalhe',
      corpo: [corpo],
      rodape: [menuRodape, btPrincipal],
    });
    // Reatribui o título com revelação M-73 (abrirDialogo cria <h2> com textContent simples).
    const h2 = dlg.querySelector('.dlg-cab h2');
    if (h2) {
      h2.replaceChildren();
      revelarEm(h2, txt(atual.titulo, 'Detalhes da ideia'));
    }
    const btFecharDlg = dlg.querySelector('.dlg-cab .botao.icone');
    if (btFecharDlg) {
      btFecharDlg.addEventListener('click', (e) => {
        if (typeof dlg.animate === 'function' && !reduzido()) {
          e.preventDefault();
          e.stopImmediatePropagation();
          fecharDialogoSuave(dlg);
        }
      }, true);
    }
    dlg.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !e.defaultPrevented && !e.isComposing && (dlg.open || dlg.hasAttribute('open'))) {
        if (typeof dlg.animate === 'function' && !reduzido()) {
          e.preventDefault();
          e.stopImmediatePropagation();
          fecharDialogoSuave(dlg);
        }
      }
    }, true);
    // Reconecta os itens do menu para fecharem o diálogo quando acionados.
    menuRodape.replaceWith(criarMenuDetalhes('Mais opções da ideia', this.itensMenuDaIdeia(atual, dlg), 'id-det-menu'));
  }

  // ---------- Fluxo A4: Usar pedido/prompt (NUNCA envia sozinho) ----------

  usarAgora(it) {
    const corpoPrompt = txt(it.corpo_prompt || it.descricao || it.titulo);
    const escreve = podeEscrever() && ehPessoa();
    const vars = extrairVariaveis(corpoPrompt, it.variaveis);

    const entregar = (textoFinal) => {
      if (!escreve) {
        copiarTexto(textoFinal, 'Prompt copiado (área em modo leitura).');
        return;
      }
      const limpo = textoLimpoParaPedido(textoFinal, 32000);
      if (!limpo) return;
      pedirPraIa(limpo, { maxLen: 32000 });
      avisar('Prompt colocado no rascunho da Caixa. Revise antes de mandar.');
    };

    if (!vars.length) {
      entregar(corpoPrompt);
      return;
    }

    const valores = {};
    const previa = h('pre.id-previa', { tabindex: '0', 'aria-label': 'Prévia do prompt' });
    const atualizarPrevia = () => {
      previa.replaceChildren();
      revelarEm(previa, substituirVariaveis(corpoPrompt, valores));
    };

    const campos = vars.map((v) => {
      const inp = h('input.campo', {
        type: 'text',
        name: v,
        'aria-label': rotuloVariavel(v),
        placeholder: `Informe ${rotuloVariavel(v).toLowerCase()}`,
        maxlength: '2000',
        autocomplete: 'off',
      });
      inp.addEventListener('input', () => {
        valores[v] = inp.value;
        atualizarPrevia();
      });
      return h('label.id-campo', h('span', rotuloVariavel(v)), inp);
    });
    atualizarPrevia();

    const dlg = abrirDialogo({
      titulo: 'Preencher detalhes do pedido',
      corpo: [
        h('div.id-form',
          h('p.apoio', 'O texto entra apenas no rascunho da Caixa para você revisar; nada é enviado sozinho.'),
          ...campos,
          h('div.id-campo', h('span', 'Prévia'), previa),
        ),
      ],
      rodape: [
        botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()),
        botao(escreve ? 'Inserir no rascunho' : 'Copiar prompt', { classe: 'primario', 'data-acao': 'inserir-rascunho' }, () => {
          const final = substituirVariaveis(corpoPrompt, valores);
          dlg.close();
          entregar(final);
        }),
      ],
    });
    const primeiro = dlg.querySelector('input');
    if (primeiro) primeiro.focus();
  }

  // ---------- Fluxo A4/S-24: Instalar agendamento/rotina (confirmação humana obrigatória) ----------

  abrirConfirmacaoAgenda(it, { reconfigurar = false } = {}) {
    const areaAcao = areaEditavelParaAcao();
    if (!podeAgendarItem(it)) {
      const msg = it && it.esfera === 'pessoal' && podeEscreverPessoal() && !areaAcao
        ? NOTA_CB3
        : 'Somente uma pessoa com permissão de escrita pode configurar agendamentos e rotinas.';
      avisar(msg, true);
      return;
    }
    const freq = it.frequencia_sugerida && typeof it.frequencia_sugerida === 'object' ? it.frequencia_sugerida : null;
    const fuso = (freq && txt(freq.fuso)) || fusoEmpresa();
    const ehRotina = it.tipo === 'rotina';
    const vinculoRotina = ehRotina && Array.isArray(it.vinculos)
      ? [...it.vinculos].reverse().find((v) => v && v.tipo === 'rotina_so' && v.id != null && v.ativo !== false)
      : null;
    const vars = extrairVariaveis(it.corpo_prompt, it.variaveis);
    const valores = {};

    const inpQuando = h('input.campo', {
      type: 'datetime-local',
      'aria-label': 'Data e hora',
      value: proximaDataLocal(freq && freq.cron, fuso),
    });
    const selRep = h('select.campo', { 'aria-label': 'Repetição' },
      REPETICOES_AG.map(([v, rot]) => h('option', { value: v }, rot)));
    selRep.value = escolherRepeticaoPadrao(freq);

    const inpCron = h('input.campo.mono', {
      type: 'text',
      value: (freq && txt(freq.cron)) || '0 9 * * 1-5',
      'aria-label': 'Expressão cron (5 campos)',
      autocomplete: 'off',
      spellcheck: 'false',
    });
    const legendaCron = h('span.apoio');
    const atualizarLegenda = () => {
      const f = fraseCron(inpCron.value, fuso);
      legendaCron.textContent = f ? `Agenda: ${f}` : `Fuso: ${fuso} · formato 5 campos (min hora dia mês semana)`;
    };
    inpCron.addEventListener('input', atualizarLegenda);
    atualizarLegenda();

    const campoPrompt = h('textarea.campo', {
      rows: '5',
      'aria-label': 'Prompt que será executado',
      maxlength: '32768',
    });
    campoPrompt.value = txt(it.corpo_prompt || it.descricao);

    const selModelo = h('select.campo', { 'aria-label': 'Modelo da rotina (opcional)', 'data-campo': 'modelo-rotina' },
      MODELOS_ROTINA_SUGERIDOS.map(([v, rot]) => h('option', { value: v }, rot)));
    const selEsforco = h('select.campo', { 'aria-label': 'Esforço da rotina (opcional)', 'data-campo': 'esforco-rotina' },
      ESFORCOS_ROTINA.map(([v, rot]) => h('option', { value: v }, rot)));
    const chkLigada = h('input', { type: 'checkbox', checked: true, 'data-campo': 'ligada-rotina' });
    const linhaLigada = h('label.id-check', chkLigada, h('span', 'Começar ligada na Agenda (desmarque para instalar pausada e ligar quando quiser)'));

    const camposVars = vars.map((v) => {
      const inp = h('input.campo', {
        type: 'text',
        'aria-label': rotuloVariavel(v),
        placeholder: `Valor para {{${v}}}`,
        maxlength: '2000',
        autocomplete: 'off',
      });
      inp.addEventListener('input', () => {
        valores[v] = inp.value;
        campoPrompt.value = substituirVariaveis(txt(it.corpo_prompt), valores);
      });
      return h('label.id-campo', h('span', rotuloVariavel(v)), inp);
    });

    const erro = h('div.alerta', { role: 'alert', hidden: true });
    const reqsFaltando = (Array.isArray(it.requisitos_status) ? it.requisitos_status : []).filter((r) => r && r.satisfeito === false);

    const btConfirmar = botao(ehRotina ? 'Confirmar e ligar na Agenda' : 'Confirmar agendamento', {
      classe: 'primario',
      'data-acao': 'confirmar-instalar-agenda',
    }, async () => {
      erro.hidden = true;
      const textoPrompt = campoPrompt.value.trim();
      if (!textoPrompt) {
        erro.hidden = false;
        erro.textContent = 'Escreva o prompt que vai rodar no horário combinado.';
        if (avancadoDet) avancadoDet.open = true;
        campoPrompt.focus();
        return;
      }
      if (ehRotina && inpCron.value.trim().split(/\s+/).length !== 5) {
        erro.hidden = false;
        erro.textContent = 'Informe um cron válido de 5 campos (ex.: 30 7 * * 1-5).';
        inpCron.focus();
        return;
      }
      let quandoMs = null;
      if (!ehRotina) {
        const iso = paraIsoNoFuso(inpQuando.value, fuso);
        quandoMs = iso ? Date.parse(iso) : NaN;
        if (!Number.isFinite(quandoMs) || quandoMs <= Date.now()) {
          erro.hidden = false;
          erro.textContent = 'Escolha uma data e hora no futuro.';
          inpQuando.focus();
          return;
        }
      }

      const textoSeguroEnvio = await protegerSegredos(textoPrompt);
      if (textoSeguroEnvio === null) return;

      btConfirmar.disabled = true;
      const ehPessoal = it.esfera === 'pessoal';
      const areaIdeia = areaParaItem(it);
      const areaAgenda = ehPessoal
        ? (areaAcao && areaAcao !== estado.areaAtiva ? areaAcao : undefined)
        : (areaIdeia || areaAcao);
      try {
        let destinoTipo = ehRotina ? 'rotina_so' : 'agendado';
        let destinoId = null;
        let editouExistente = false;

        if (ehRotina) {
          // Achado #3: ao reconfigurar uma rotina já vinculada e ativa (admin), edita in-place via PATCH
          // sem gerar colisão de slug 409 nem duplicar rotina na Agenda.
          const podePatchRotina = Boolean(
            reconfigurar
            && vinculoRotina
            && (!estado.eu || !estado.eu.papel || estado.eu.papel === 'administrador'),
          );
          if (podePatchRotina) {
            try {
              const corpoPatch = {
                cron: inpCron.value.trim(),
                fuso,
                prompt: textoSeguroEnvio,
                ligada: Boolean(chkLigada.checked),
              };
              if (selModelo.value) corpoPatch.modelo = selModelo.value;
              if (selEsforco.value) corpoPatch.esforco = selEsforco.value;
              await chamar(`/api/orq/rotinas-so/${enc(vinculoRotina.id)}`, {
                metodo: 'PATCH',
                chave: novaChave(),
                corpo: corpoPatch,
              });
              destinoId = vinculoRotina.id;
              editouExistente = true;
            } catch (ePatch) {
              const st = ePatch && ePatch.status;
              if (st !== 403 && st !== 404 && st !== 405 && !ehIndisponivel(ePatch)) throw ePatch;
            }
          }

          if (!editouExistente) {
            const criarRotina = async (tentativa = 0) => {
              const corpoRot = {
                slug: slugRotinaUnico(it, sufixoSlugUnico(tentativa)),
                nome: txt(it.titulo).slice(0, 120),
                descricao: txt(it.descricao).slice(0, 280),
                grupo: txt(it.categoria, 'ideias'),
                modo: 'agente',
                cron: inpCron.value.trim(),
                fuso,
                ligada: Boolean(chkLigada.checked),
                cwd: '',
                comando: '',
                gate_cmd: '',
                prompt: textoSeguroEnvio,
                webhook: false,
              };
              if (selModelo.value) corpoRot.modelo = selModelo.value;
              if (selEsforco.value) corpoRot.esforco = selEsforco.value;
              if (areaAgenda) corpoRot.area_trabalho = areaAgenda;
              return chamar('/api/orq/rotinas-so', {
                metodo: 'POST',
                chave: novaChave(),
                corpo: corpoRot,
              });
            };
            try {
              let respRot;
              try {
                respRot = await criarRotina(0);
              } catch (e409) {
                if (!e409 || e409.status !== 409) throw e409;
                respRot = await criarRotina(1);
              }
              const { dados } = respRot;
              destinoId = dados.id ?? (dados.rotina && dados.rotina.id);
            } catch (eRot) {
              if (!ehIndisponivel(eRot)) throw eRot;
              // Fallback quando servidor ainda não tem POST /api/orq/rotinas-so
              destinoTipo = 'agendado';
              const rep = Number(escolherRepeticaoPadrao(freq)) || 1440;
              const iso = paraIsoNoFuso(proximaDataLocal(inpCron.value.trim(), fuso), fuso);
              const corpoAgFb = { texto: textoSeguroEnvio, quando: Math.round(Date.parse(iso)), repetir: rep };
              if (areaAgenda) corpoAgFb.area_trabalho = areaAgenda;
              const { dados } = await chamar('/api/orq/agendados', {
                metodo: 'POST',
                chave: novaChave(),
                corpo: corpoAgFb,
              });
              destinoId = dados.id ?? (dados.agendado && dados.agendado.id);
            }
          }
        } else {
          try {
            const corpoAg = {
              texto: textoSeguroEnvio,
              quando: Math.round(quandoMs),
              repetir: Number(selRep.value) || 0,
            };
            if (areaAgenda) corpoAg.area_trabalho = areaAgenda;
            const { dados } = await chamar('/api/orq/agendados', {
              metodo: 'POST',
              chave: novaChave(),
              corpo: corpoAg,
            });
            destinoId = dados.id ?? (dados.agendado && dados.agendado.id);
          } catch (eAg) {
            if (!ehIndisponivel(eAg)) throw eAg;
            const corpoFb = {
              quando: Math.round(quandoMs),
              repetir: Number(selRep.value) || 0,
              fuso,
              texto: textoSeguroEnvio,
              de_agente: false,
            };
            if (areaAgenda) corpoFb.area = areaAgenda;
            const { dados } = await chamar('/api/v1/agenda/agendados', {
              metodo: 'POST',
              chave: novaChave(),
              corpo: corpoFb,
            });
            destinoId = dados.id ?? (dados.agendado && dados.agendado.id);
          }
        }

        if (editouExistente) {
          await this.carregar(true, { silencioso: true });
        } else {
          const jaInstalada = Boolean(it.instalada || it.estado_efetivo === 'instalada');
          const rotaVinculo = jaInstalada && destinoId != null
            ? `/api/v1/ideias/${enc(it.id)}/vincular`
            : `/api/v1/ideias/${enc(it.id)}/instalar`;
          const corpoInstalar = {};
          if (!ehPessoal && areaIdeia) corpoInstalar.area = areaIdeia;
          if (destinoId != null) {
            corpoInstalar.destino_tipo = destinoTipo;
            corpoInstalar.destino_id = String(destinoId);
          }
          const { dados: dInst } = await chamar(rotaVinculo, {
            metodo: 'POST',
            chave: novaChave(),
            corpo: corpoInstalar,
          });
          if (dInst && dInst.item) this.mesclarItem(dInst.item);
          else await this.carregar(true, { silencioso: true });
        }
        emitir('ideias-paleta-mudou', {});

        dlg.close();
        avisarComBotao(
          editouExistente
            ? 'Configuração da rotina atualizada na Agenda.'
            : (ehRotina ? (chkLigada.checked ? 'Rotina ligada na Agenda.' : 'Rotina instalada pausada na Agenda.') : 'Agendamento criado na Agenda.'),
          'Ver na Agenda',
          () => emitir('navegar', { vista: 'agenda', subvista: destinoTipo === 'rotina_so' ? 'rotinas' : 'agendados' }),
        );
      } catch (e) {
        erro.hidden = false;
        erro.textContent = `${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
      } finally {
        btConfirmar.disabled = false;
      }
    });

    if (ehRotina) {
      chkLigada.addEventListener('change', () => {
        btConfirmar.textContent = chkLigada.checked ? 'Confirmar e ligar na Agenda' : 'Instalar pausada na Agenda';
      });
    }

    const avancadoDet = h('details.id-avancado',
      h('summary', 'Ajustes avançados'),
      h('div.id-avancado-corpo',
        ehRotina
          ? h('div.id-form-2',
            h('label.id-campo', h('span', 'Modelo (opcional)'), selModelo),
            h('label.id-campo', h('span', 'Esforço (opcional)'), selEsforco),
          )
          : null,
        ehRotina ? linhaLigada : null,
        h('label.id-campo', h('span', 'Prompt editável'), campoPrompt),
      ),
    );

    const dlg = abrirDialogo({
      titulo: ehRotina ? 'Confirmar rotina na Agenda' : 'Confirmar agendamento',
      corpo: [
        h('div.id-form',
          h('div.id-faixa.vez', { role: 'note', 'data-fronteira': 'S-24' },
            icone('cadeado'),
            h('span', 'Nada liga sem sua confirmação. Rotinas e agendamentos rodam como serviço e nunca aprovam gasto, deploy ou envio externo sozinhos (S-24).'),
          ),
          reqsFaltando.length ? h('div.id-faixa', { role: 'note' },
            h('span', `Conectores recomendados ainda não ativos: ${reqsFaltando.map((r) => rotuloRequisito(r.chave)).join(', ')}. Você pode instalar agora e conectar depois em Conexões.`),
          ) : null,
          ehRotina
            ? h('label.id-campo', h('span', `Quando rodar (${freq && freq.rotulo ? txt(freq.rotulo) : fuso})`), inpCron, legendaCron)
            : h('div.id-form-2',
              h('label.id-campo', h('span', `Data e hora (${fuso})`), inpQuando),
              h('label.id-campo', h('span', 'Repetição'), selRep),
            ),
          ...camposVars,
          avancadoDet,
          erro,
        ),
      ],
      rodape: [botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()), btConfirmar],
    });
  }

  // ---------- Instalar pedido na paleta /, desinstalar, dispensar, restaurar, apagar ----------

  async instalarPedidoNaPaleta(it, dlgAtual = null) {
    if (!podeEscreverItem(it)) return;
    try {
      const corpo = { salvar_na_paleta: true };
      const area = areaParaItem(it);
      if (area) corpo.area = area;
      const { dados } = await chamar(`/api/v1/ideias/${enc(it.id)}/instalar`, {
        metodo: 'POST',
        chave: novaChave(),
        corpo,
      });
      if (dados && dados.item) this.mesclarItem(dados.item);
      else await this.carregar(true, { silencioso: true });
      emitir('ideias-paleta-mudou', {});
      if (dlgAtual && dlgAtual.open) dlgAtual.close();
      avisar('Ideia salva na paleta / do compositor.');
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
  }

  async desinstalarIdeia(it, dlgAtual = null) {
    if (!podeEscreverItem(it)) return;
    const ok = await confirmar({
      titulo: 'Desinstalar esta ideia?',
      texto: 'A ideia volta para disponível e os vínculos nela são removidos. Agendamentos ou rotinas já criados na Agenda continuam lá até você pausá-los ou removê-los.',
      rotuloOk: 'Desinstalar',
      perigo: true,
    });
    if (!ok) return;
    try {
      const corpo = {};
      const area = areaParaItem(it);
      if (area) corpo.area = area;
      const { dados } = await chamar(`/api/v1/ideias/${enc(it.id)}/desinstalar`, {
        metodo: 'POST',
        chave: novaChave(),
        corpo,
      });
      if (dados && dados.item) this.mesclarItem(dados.item);
      else await this.carregar(true, { silencioso: true });
      emitir('ideias-paleta-mudou', {});
      if (dlgAtual && dlgAtual.open) dlgAtual.close();
      avisar('Ideia desinstalada.');
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
  }

  async dispensarIdeia(it, dlgAtual = null) {
    if (!podeEscreverItem(it)) return;
    const alvo = this.itens.find((x) => x && x.id === it.id) || it;
    const anterior = { ...alvo };
    const li = this.raiz.querySelector(`li.id-linha[data-ideia-id="${txt(it.id).replace(/"/g, '')}"]`);
    alvo.estado_efetivo = 'dispensada';
    if (dlgAtual && dlgAtual.open) fecharDialogoSuave(dlgAtual);
    if (li && !this.mostrarDispensadas && typeof li.animate === 'function' && !reduzido()) {
      await animarSaida(li, false, { duracao: 140 });
    }
    this.renderConteudo();
    let itemServidor = null;
    try {
      const corpo = {};
      const area = areaParaItem(it);
      if (area) corpo.area = area;
      if (anterior.etag) corpo.etag_base = anterior.etag;
      const { dados } = await chamar(`/api/v1/ideias/${enc(it.id)}/dispensar`, {
        metodo: 'POST',
        chave: novaChave(),
        corpo,
      });
      itemServidor = dados && dados.item ? dados.item : null;
      if (itemServidor) this.mesclarItem(itemServidor);
      avisarComBotao('Ideia dispensada.', 'Desfazer', () => this.restaurarIdeia(itemServidor || alvo), false, 5000);
    } catch (e) {
      const i = this.itens.findIndex((x) => x && x.id === it.id);
      if (i >= 0) this.itens[i] = anterior;
      this.renderConteudo();
      avisar(mensagemAmigavel(e), true);
    }
  }

  async restaurarIdeia(it, dlgAtual = null) {
    if (!podeEscreverItem(it)) return;
    try {
      const corpo = {};
      const area = areaParaItem(it);
      if (area) corpo.area = area;
      if (it.etag) corpo.etag_base = it.etag;
      const { dados } = await chamar(`/api/v1/ideias/${enc(it.id)}/restaurar`, {
        metodo: 'POST',
        chave: novaChave(),
        corpo,
      });
      if (dados && dados.item) this.mesclarItem(dados.item);
      else await this.carregar(true, { silencioso: true });
      if (dlgAtual && dlgAtual.open) dlgAtual.close();
      avisar('Ideia restaurada.');
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
  }

  async apagarIdeia(it, dlgAtual = null) {
    if (!podeEscreverItem(it)) return;
    const ok = await confirmar({
      titulo: 'Apagar esta ideia?',
      texto: 'A ideia própria será removida. Agendamentos e rotinas já criados na Agenda não são apagados.',
      rotuloOk: 'Apagar',
      perigo: true,
    });
    if (!ok) return;
    try {
      const q = new URLSearchParams();
      if (it.etag) q.set('etag_base', it.etag);
      const area = areaParaItem(it);
      if (area) q.set('area', area);
      await chamar(`/api/v1/ideias/${enc(it.id)}${q.toString() ? `?${q.toString()}` : ''}`, {
        metodo: 'DELETE',
        chave: novaChave(),
      });
      this.itens = this.itens.filter((x) => x && x.id !== it.id);
      emitir('ideias-paleta-mudou', {});
      if (dlgAtual && dlgAtual.open) dlgAtual.close();
      this.renderConteudo();
      avisar('Ideia apagada.');
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
  }

  // ---------- Ver / editar prompt ----------

  abrirPromptCompleto(it) {
    const editavel = Boolean(it.editavel) && podeEscreverItem(it);
    if (editavel) {
      this.abrirFormularioIdeia(it);
      return;
    }
    const escreveCaixa = podeEscreverEmpresa();
    const podeDuplicar = podeEscreverEmpresa() || podeEscreverPessoal();
    const previa = h('pre.id-previa', { tabindex: '0', 'aria-label': 'Prompt completo' });
    revelarEm(previa, txt(it.corpo_prompt || it.descricao));
    const ocultos = contarOcultos(txt(it.corpo_prompt));
    const dlg = abrirDialogo({
      titulo: 'Prompt da ideia',
      corpo: [
        h('div.id-form',
          ocultos > 0 ? h('div.id-faixa.vez', { role: 'note' }, icone('olho'), h('span', `${ocultos} caractere(s) oculto(s) revelado(s) como U+XXXX.`)) : null,
          h('p.apoio', it.origem === 'fabrica' ? 'Ideia de fábrica (somente leitura). Você pode copiar, usar no rascunho ou duplicar como cópia editável.' : 'Texto completo do prompt.'),
          previa,
        ),
      ],
      rodape: [
        botao('Fechar', { classe: 'fantasma' }, () => dlg.close()),
        botao('Copiar', { classe: 'pequeno' }, () => copiarTexto(txt(it.corpo_prompt))),
        podeDuplicar ? botao('Duplicar editável', { classe: 'pequeno', 'data-acao': 'duplicar-ideia' }, () => {
          dlg.close();
          this.abrirFormularioIdeia({ ...it, id: null, origem: 'customizada', editavel: true, titulo: `${txt(it.titulo).slice(0, 128)} (cópia)` });
        }) : null,
        botao(escreveCaixa ? 'Usar no rascunho' : 'Copiar prompt', { classe: 'primario' }, () => {
          dlg.close();
          this.usarAgora(it);
        }),
      ].filter(Boolean),
    });
  }

  // ---------- Brainstorming personalizado ----------

  abrirDialogoBrainstorming(opcoes = {}) {
    const podeEmp = podeEscreverEmpresa();
    const podePes = podeEscreverPessoal();
    const areaAcao = areaEditavelParaAcao();
    if (!podeEmp && !podePes) {
      avisar('Somente uma pessoa com permissão de escrita pode iniciar brainstorming.', true);
      return;
    }
    const esferaReq = opcoes && typeof opcoes.esfera === 'string' ? opcoes.esfera : '';
    let esfera = (esferaReq === 'empresa' || esferaReq === 'pessoal' || esferaReq === 'ambas') && (esferaReq === 'pessoal' || podeEmp)
      ? esferaReq
      : (!podeEmp || this.subvista === 'pessoal' ? 'pessoal' : 'empresa');
    const bts = new Map();
    const seg = h('div.id-seg', { role: 'radiogroup', 'aria-label': 'Escopo do brainstorming' },
      [['empresa', 'Para a empresa'], ['pessoal', 'Pessoal'], ['ambas', 'Ambos']].map(([id, rot]) => {
        const desabilitado = !areaAcao || (id !== 'pessoal' && !podeEmp);
        const b = h('button.id-seg-op', {
          type: 'button',
          role: 'radio',
          'aria-checked': id === esfera ? 'true' : 'false',
          'data-escopo': id,
          disabled: desabilitado || undefined,
          title: !areaAcao ? NOTA_CB3 : (desabilitado ? 'Área ativa em modo somente leitura' : undefined),
        }, rot);
        b.addEventListener('click', () => {
          if (b.disabled) return;
          esfera = id;
          for (const [k, x] of bts) x.setAttribute('aria-checked', k === id ? 'true' : 'false');
        });
        bts.set(id, b);
        return b;
      }),
    );

    const campoFoco = h('textarea.campo', {
      rows: '3',
      maxlength: '400',
      placeholder: 'Opcional: o que você quer destravar agora? Ex.: reduzir e resumir a Wiki, aproveitar cota do Antigravity, automatizar briefings.',
      'aria-label': 'Foco opcional do brainstorming',
    });
    if (opcoes && typeof opcoes.foco === 'string' && opcoes.foco.trim()) {
      campoFoco.value = opcoes.foco.trim().slice(0, 400);
    }
    const erro = h('div.alerta', { role: 'alert', hidden: true });

    const textoFallback = () => {
      const alvo = esfera === 'ambas' ? 'para a empresa e pessoal' : esfera === 'pessoal' ? 'pessoal' : 'para a empresa';
      const foco = textoLimpoParaPedido(campoFoco.value, 400);
      return `Faça um brainstorming personalizado (${alvo}) analisando o contexto da área, equipe, rotinas, memórias e histórico recente, e salve sugestões sob medida via orq_ideias (ação propor) sem ligar nenhuma rotina automaticamente.${foco ? ` Foco principal: ${foco}` : ''}`;
    };

    const btIniciar = botao('Iniciar brainstorming', {
      classe: 'primario',
      'data-acao': 'brainstorming-iniciar',
      disabled: !areaAcao || undefined,
      title: !areaAcao ? NOTA_CB3 : undefined,
    }, async () => {
      if (!areaAcao) return;
      erro.hidden = true;
      btIniciar.disabled = true;
      try {
        const corpo = { esfera };
        if (esfera !== 'pessoal') {
          corpo.area = estado.areaAtiva || areaAcao || 'trabalho';
        } else if (areaAcao && areaAcao !== estado.areaAtiva) {
          corpo.area = areaAcao;
        }
        const focoLimpo = campoFoco.value.trim().slice(0, 400);
        if (focoLimpo) corpo.foco = focoLimpo;
        const { dados } = await chamar('/api/v1/ideias/brainstorming', {
          metodo: 'POST',
          chave: novaChave(),
          corpo,
        });
        this.ultimaRodada = dados.rodada || { estado: 'em_andamento', sessao_id: dados.sessao_id, conversa_id: dados.conversa_id };
        dlg.close();
        this.subvistaEscolhidaManual = true;
        this.definirSubvista('para-voce');
        this.renderConteudo();
        const sid = resolverIdSessao(txt(dados.sessao_id) || txt(dados.conversa_id) || txt(dados.rodada && dados.rodada.sessao_id) || txt(dados.rodada && dados.rodada.conversa_id));
        if (sid) emitir('abrir-sessao', { sessao: sid });
        avisar('Brainstorming iniciado. As sugestões aparecem em Para você assim que o agente salvar.');
      } catch (e) {
        if (ehIndisponivel(e)) {
          dlg.close();
          if (podeEmp) {
            pedirPraIa(textoFallback());
            avisar('Rota de brainstorming ainda indisponível: prompt colocado no rascunho da Caixa.');
          } else {
            copiarTexto(textoFallback(), 'Rota de brainstorming indisponível: prompt copiado.');
          }
          return;
        }
        erro.hidden = false;
        erro.textContent = `${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
      } finally {
        btIniciar.disabled = !areaAcao;
      }
    });

    const dlg = abrirDialogo({
      titulo: 'Fazer brainstorming pra mim',
      corpo: [
        h('div.id-form',
          !areaAcao ? h('div.id-faixa.vez', { role: 'note', 'data-fronteira': 'C-B3' }, icone('cadeado'), h('span', NOTA_CB3)) : null,
          h('p.apoio', 'O agente lê seu contexto autorizado (áreas, equipe, rotinas ativas, memórias e conectores) e salva sugestões personalizadas na aba Para você. Nenhuma rotina é ligada nem pedido enviado sem seu ok.'),
          h('div.id-campo', h('span', 'Para onde'), seg),
          h('label.id-campo', h('span', 'Foco opcional'), campoFoco),
          erro,
        ),
      ],
      rodape: [
        botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()),
        podeEmp ? botao('Revisar na Caixa', { classe: 'pequeno', 'data-acao': 'brainstorming-caixa' }, () => {
          dlg.close();
          pedirPraIa(textoFallback());
          avisar('Prompt de brainstorming colocado no rascunho da Caixa.');
        }) : null,
        btIniciar,
      ].filter(Boolean),
    });
  }

  // ---------- Criar / Editar ideia própria ----------

  abrirFormularioIdeia(existente = null) {
    const editando = Boolean(existente && existente.id);
    const podeEmp = podeEscreverEmpresa();
    const podePes = podeEscreverPessoal();
    if (editando ? !podeEscreverItem(existente) : (!podeEmp && !podePes)) return;
    const esferaInicial = editando
      ? (existente.esfera === 'pessoal' ? 'pessoal' : 'empresa')
      : (!podeEmp ? 'pessoal' : ((existente && existente.esfera) || (this.subvista === 'pessoal' ? 'pessoal' : 'empresa')));
    let iconeEscolhido = (existente && Object.hasOwn(ICONES_IDEIA, existente.icone) && existente.icone) || 'centelha';

    const inpTit = h('input.campo', {
      type: 'text',
      value: txt(existente && existente.titulo),
      maxlength: '140',
      placeholder: 'Ex.: Posso resumir os chamados críticos toda sexta às 17h.',
      'aria-label': 'Título em primeira pessoa',
      autocomplete: 'off',
    });
    const inpDesc = h('textarea.campo', {
      rows: '2',
      maxlength: '500',
      placeholder: '1 ou 2 linhas explicando o que o agente faz por você.',
      'aria-label': 'Descrição curta',
    });
    inpDesc.value = txt(existente && existente.descricao);

    const optEmpresa = h('option', { value: 'empresa', disabled: (!editando && !podeEmp) || undefined }, !editando && !podeEmp ? 'Empresa (área somente leitura)' : 'Empresa');
    const selEsfera = h('select.campo', { 'aria-label': 'Esfera', disabled: editando || undefined },
      optEmpresa,
      h('option', { value: 'pessoal' }, 'Pessoal'),
    );
    selEsfera.value = esferaInicial;

    const selCat = h('select.campo', { 'aria-label': 'Categoria' });
    const repopularCats = () => {
      const lista = this.categorias.filter((c) => c.esfera === selEsfera.value);
      const usar = lista.length ? lista : CATEGORIAS_PADRAO.filter((c) => c.esfera === selEsfera.value);
      const atual = (existente && existente.categoria) || selCat.value;
      limpar(selCat, usar.map((c) => h('option', { value: c.id }, c.nome)));
      if (usar.some((c) => c.id === atual)) selCat.value = atual;
    };
    repopularCats();
    selEsfera.addEventListener('change', repopularCats);

    const selTipo = h('select.campo', { 'aria-label': 'Tipo da ideia' },
      h('option', { value: 'pedido' }, 'Pedido (prompt pronto)'),
      h('option', { value: 'agendamento' }, 'Agendamento'),
      h('option', { value: 'rotina' }, 'Rotina recorrente'),
    );
    selTipo.value = txt(existente && existente.tipo, 'pedido');

    const freqEx = existente && existente.frequencia_sugerida;
    const inpFreqRot = h('input.campo', {
      type: 'text',
      value: txt(freqEx && freqEx.rotulo),
      placeholder: 'Ex.: Toda segunda às 09:00',
      'aria-label': 'Frequência sugerida',
      autocomplete: 'off',
    });
    const inpFreqCron = h('input.campo.mono', {
      type: 'text',
      value: txt(freqEx && freqEx.cron),
      placeholder: '0 9 * * 1',
      'aria-label': 'Cron sugerido (5 campos)',
      autocomplete: 'off',
      spellcheck: 'false',
    });
    const blocoFreq = h('div.id-form-2',
      h('label.id-campo', h('span', 'Horário sugerido'), inpFreqRot),
      h('label.id-campo', h('span', 'Cron (5 campos)'), inpFreqCron),
    );
    const ajustarFreq = () => { blocoFreq.hidden = selTipo.value === 'pedido'; };
    selTipo.addEventListener('change', ajustarFreq);
    ajustarFreq();

    const inpComo = h('textarea.campo', {
      rows: '2',
      maxlength: '600',
      placeholder: 'Opcional: descreva o fluxo e o que é entregue no final.',
      'aria-label': 'Como funciona',
    });
    inpComo.value = txt(existente && existente.como_funciona);

    const inpPrompt = h('textarea.campo', {
      rows: '5',
      maxlength: '32768',
      placeholder: 'Prompt completo. Use {{variavel}} em minúsculas para pedir um valor antes de inserir no rascunho.',
      'aria-label': 'Corpo do prompt',
    });
    inpPrompt.value = txt(existente && existente.corpo_prompt);

    const btsIc = new Map();
    const gradeIcones = h('div.id-icone-grade', { role: 'radiogroup', 'aria-label': 'Ícone da ideia' },
      CHAVES_ICONE_IDEIA.map((k) => {
        const b = h('button.id-icone-op', {
          type: 'button',
          role: 'radio',
          'aria-checked': k === iconeEscolhido ? 'true' : 'false',
          'aria-label': k,
          title: k,
        }, criarIconeIdeia(k));
        b.addEventListener('click', () => {
          iconeEscolhido = k;
          for (const [id, el] of btsIc) el.setAttribute('aria-checked', id === k ? 'true' : 'false');
        });
        btsIc.set(k, b);
        return b;
      }),
    );

    const erro = h('div.alerta', { role: 'alert', hidden: true });

    const btSalvar = botao(editando ? 'Salvar alterações' : 'Criar ideia', { classe: 'primario', 'data-acao': 'salvar-ideia' }, async () => {
      erro.hidden = true;
      const titulo = inpTit.value.trim();
      const descricao = inpDesc.value.trim();
      const corpo_prompt = normalizarVariaveisPrompt(inpPrompt.value.trim());
      if (!titulo) { erro.hidden = false; erro.textContent = 'Informe o título da ideia.'; inpTit.focus(); return; }
      if (!corpo_prompt) { erro.hidden = false; erro.textContent = 'Escreva o prompt da ideia.'; inpPrompt.focus(); return; }

      const variaveis = extrairVariaveis(corpo_prompt);
      const tipo = selTipo.value;
      let frequencia_sugerida = null;
      if (tipo !== 'pedido') {
        const cron = inpFreqCron.value.trim() || '0 9 * * 1-5';
        if (cron.split(/\s+/).length !== 5) {
          erro.hidden = false;
          erro.textContent = 'O cron sugerido precisa ter 5 campos (ex.: 0 9 * * 1).';
          inpFreqCron.focus();
          return;
        }
        frequencia_sugerida = {
          rotulo: inpFreqRot.value.trim() || fraseCron(cron, fusoEmpresa()) || cron,
          cron,
          intervalo_minutos: 1440,
          fuso: fusoEmpresa(),
        };
      }

      const corpo = {
        categoria: selCat.value,
        tipo,
        icone: iconeEscolhido,
        titulo,
        descricao: descricao || titulo,
        como_funciona: inpComo.value.trim(),
        corpo_prompt,
        variaveis,
        frequencia_sugerida,
      };
      if (editando) {
        if (existente.etag) corpo.etag_base = existente.etag;
      } else {
        corpo.esfera = selEsfera.value;
        if (selEsfera.value === 'empresa') corpo.area = estado.areaAtiva || 'trabalho';
      }

      btSalvar.disabled = true;
      try {
        const url = editando ? `/api/v1/ideias/${enc(existente.id)}` : '/api/v1/ideias';
        const { dados } = await chamar(url, { metodo: editando ? 'PATCH' : 'POST', chave: novaChave(), corpo });
        const salvo = dados.ideia || dados.item;
        if (salvo) this.mesclarItem(salvo);
        else await this.carregar(true, { silencioso: true });
        emitir('ideias-paleta-mudou', {});
        dlg.close();
        if (!editando) {
          this.subvistaEscolhidaManual = true;
          this.definirSubvista(selEsfera.value === 'pessoal' ? 'pessoal' : 'empresa');
        }
        avisar(editando ? 'Ideia atualizada.' : 'Ideia criada.');
      } catch (e) {
        erro.hidden = false;
        erro.textContent = `${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
      } finally {
        btSalvar.disabled = false;
      }
    });

    const dlg = abrirDialogo({
      titulo: editando ? 'Editar ideia' : 'Nova ideia',
      corpo: [
        h('div.id-form',
          h('label.id-campo', h('span', 'Título (1ª pessoa)'), inpTit),
          h('label.id-campo', h('span', 'Descrição curta'), inpDesc),
          h('div.id-form-2',
            h('label.id-campo', h('span', 'Seção'), selEsfera),
            h('label.id-campo', h('span', 'Categoria'), selCat),
          ),
          h('label.id-campo', h('span', 'Tipo'), selTipo),
          blocoFreq,
          h('div.id-campo', h('span', 'Ícone'), gradeIcones),
          h('label.id-campo', h('span', 'Como funciona (opcional)'), inpComo),
          h('label.id-campo', h('span', 'Prompt'), inpPrompt, h('span.ajuda', 'Use {{variavel}} em minúsculas (a-z, 0-9, _) para pedir um campo antes de inserir no rascunho.')),
          erro,
        ),
      ],
      rodape: [botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()), btSalvar],
    });
    inpTit.focus();
  }

  mesclarItem(novo) {
    if (!novo || !novo.id) return;
    const i = this.itens.findIndex((x) => x && x.id === novo.id);
    if (i >= 0) this.itens[i] = novo;
    else this.itens.unshift(novo);
    this.renderConteudo();
  }
}
