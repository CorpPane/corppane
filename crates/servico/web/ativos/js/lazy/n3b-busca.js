// Paleta unificada de busca rápida (Ctrl+K / Ctrl+Shift+K) com abertura em 0ms.
// Combina busca local instantânea (sem acento/caixa) + busca remota (/api/v1/busca, debounce 180ms),
// prefixos (> @ # / !), chips clicáveis, recentes em memória e ARIA Combobox/Listbox completo.
// 100% CSP C-8 / Trusted Types, sem HTML cru, sem estilo inline e com revelação M-73.

import { abrirDialogo } from '../dialogos.js';
import { estado, ehSoApps, ouvir } from '../estado.js';
import { criarAvatar } from '../avatar.js';
import { textoBusca, ordenarSessoes } from '../vistas.js';
import { ROTULO_ESTADO, resumoPasta } from '../util.js';
import { garantirCss, ler, listaDe, T, pegar, qs, ehFaltando, abrirConversa, irPara, quando, h, limpar, icone, txt } from './n3b-base.js';
import { resolverIdSessao } from './sessao-id.js';
import { storeServidores } from './servidores-api.js';
import { itensPaletaServidores } from './servidores-arvore.js';

export const TIPOS_BUSCA = {
  conversa: ['Conversas', 'conversas'],
  tarefa: ['Tarefas', 'agenda'],
  drive: ['Drive', 'pasta'],
  wiki: ['Wiki', 'livro'],
  memoria: ['Memória', 'equipe'],
  arquivo: ['Arquivos', 'arquivo'],
  config: ['Configurações', 'config'],
};

const DEBOUNCE_REMOTO_MS = 180;
const MAX_RECENTES = 6;

const PREFIXOS = {
  '>': 'comandos',
  '@': 'equipe',
  '#': 'conversas',
  '/': 'conteudo',
  '!': 'servidores',
};

const CHIPS = [
  ['tudo', 'Tudo'],
  ['comandos', 'Comandos'],
  ['conversas', 'Conversas'],
  ['equipe', 'Equipe'],
  ['conteudo', 'Drive & Wiki'],
  ['servidores', 'Servidores'],
];

const CHIPS_SO_APPS = [
  ['tudo', 'Tudo'],
  ['comandos', 'Comandos'],
];

const ROTULOS_VISTAS_PADRAO = {
  caixa: 'Caixa',
  ideias: 'Ideias',
  porti: 'Por ti',
  subir: 'Subir',
  conversas: 'Conversas',
  equipe: 'Equipe',
  agenda: 'Agenda',
  conhecimento: 'Drive & Wiki',
  arquivos: 'Arquivos',
  navegador: 'Navegador',
  terminal: 'Terminal',
  apps: 'Apps',
  conexoes: 'Conexões',
  config: 'Configurações',
};

const ROTAS_PADRAO = {
  caixa: '/caixa',
  ideias: '/ideias',
  porti: '/por-ti',
  subir: '/subir',
  conversas: '/conversas',
  equipe: '/equipe',
  agenda: '/agenda',
  conhecimento: '/conhecimento',
  arquivos: '/arquivos',
  navegador: '/navegador',
  terminal: '/terminal',
  apps: '/apps',
  conexoes: '/conexoes',
  config: '/config',
};

const ORDEM_GRUPOS = [
  'recente',
  'acao',
  'area',
  'ir',
  'conversa',
  'equipe',
  'entrega',
  'tarefa',
  'servidor',
  'drive',
  'wiki',
  'memoria',
  'arquivo',
  'config',
];

const META_GRUPOS = {
  recente: ['Recentes', 'historico'],
  acao: ['Ações', 'ideias'],
  area: ['Áreas', 'camadas'],
  ir: ['Ir para', 'externo'],
  conversa: ['Conversas', 'conversas'],
  equipe: ['Equipe', 'equipe'],
  entrega: ['Entregas', 'subir'],
  tarefa: ['Tarefas', 'agenda'],
  servidor: ['Servidores', 'nos'],
  drive: ['Drive', 'pasta'],
  wiki: ['Wiki', 'livro'],
  memoria: ['Memória', 'equipe'],
  arquivo: ['Arquivos', 'arquivo'],
  config: ['Configurações', 'config'],
};

let recentesMemoria = [];
ouvir('estado-limpo', () => { recentesMemoria = []; });

/** Normaliza texto removendo acentos e convertendo para minúsculas. */
export const normBusca = (s) => txt(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();

/** Confere se todos os termos da consulta (normalizada) aparecem no alvo (normalizado). */
function casaTermos(alvo, qNorm) {
  if (!qNorm) return true;
  const alvoNorm = normBusca(alvo);
  const palavras = qNorm.split(/\s+/).filter(Boolean);
  return palavras.every((p) => alvoNorm.includes(p));
}

/** Separa prefixo rápido (> @ # / !) do termo digitado. */
export function interpretarPrefixo(valor) {
  const bruto = String(valor || '');
  const semEsq = bruto.trimStart();
  const primeiro = semEsq[0];
  if (primeiro && Object.prototype.hasOwnProperty.call(PREFIXOS, primeiro)) {
    return {
      prefixo: primeiro,
      chip: PREFIXOS[primeiro],
      termo: semEsq.slice(1).trim(),
    };
  }
  return { prefixo: '', chip: null, termo: semEsq.trim() };
}

/** Limpa os recentes mantidos em memória na sessão. */
export function limparRecentesBusca() {
  recentesMemoria = [];
}

function registrarRecente(item) {
  if (!item || !item.chave || !item.titulo) return;
  recentesMemoria = [
    {
      chave: item.chave,
      tipo: item.tipo || 'recente',
      iconeNome: item.iconeNome || 'historico',
      titulo: item.titulo,
      apoio: item.apoio || '',
      meta: item.meta || '',
      executar: item.executar,
      secundarias: item.secundarias || [],
    },
    ...recentesMemoria.filter((x) => x.chave !== item.chave),
  ].slice(0, MAX_RECENTES);
}

/** Atalhos locais para seções de Configurações (Passkeys, 2FA, Conta, etc.). */
export const ATALHOS_CONFIG = [
  {
    tipo: 'config',
    id: 'conta',
    secao: 'conta',
    titulo: 'Conta · Passkeys, 2FA e senha',
    trecho: 'Configurações › Conta — cadastrar e remover Passkeys, verificação em dois passos (2FA), sessões e senha',
    termos: 'conta passkey passkeys webauthn biometria fido 2fa totp dois passos autenticador senha sessoes perfil seguranca',
  },
  {
    tipo: 'config',
    id: 'avisos',
    secao: 'avisos',
    titulo: 'Avisos e aparelhos',
    trecho: 'Configurações › Avisos — parear aparelho, notificações e não perturbe',
    termos: 'avisos notificacoes aparelhos parear qr push',
  },
  {
    tipo: 'config',
    id: 'aparencia',
    secao: 'aparencia',
    titulo: 'Aparência e tema',
    trecho: 'Configurações › Aparência — tema claro/escuro, paleta e cor da marca',
    termos: 'aparencia tema claro escuro paleta cor fonte',
  },
];

/** Filtra os atalhos de Configurações por termo (sem acento e sem diferenciar caixa). */
export function buscarAtalhosConfig(q) {
  const n = normBusca(q).trim();
  if (n.length < 2) return [];
  const palavras = n.split(/\s+/).filter(Boolean);
  return ATALHOS_CONFIG.filter((a) => {
    const alvo = normBusca(`${a.titulo} ${a.trecho} ${a.termos}`);
    return palavras.every((p) => alvo.includes(p));
  });
}

/** Agrupa os resultados por tipo, na ordem de TIPOS_BUSCA. */
export function agrupar(itens) {
  const g = new Map(Object.keys(TIPOS_BUSCA).map((k) => [k, []]));
  for (const it of itens) {
    const t = txt(ler(it, 'tipo', 'fonte'));
    if (g.has(t)) g.get(t).push(it);
  }
  return [...g.entries()].filter(([, l]) => l.length);
}

/** Leva ao destino do resultado (conversa no painel; o resto, na vista dona). */
export function abrirResultado(it) {
  const t = txt(ler(it, 'tipo', 'fonte'));
  const id = txt(ler(it, 'id', 'ref'));
  if (t === 'conversa') return abrirConversa(id);
  if (t === 'tarefa') return irPara('agenda', 'tarefas');
  if (t === 'drive') return irPara('conhecimento', 'drive');
  if (t === 'wiki') return irPara('conhecimento', 'wiki');
  if (t === 'memoria') return irPara('equipe', 'memoria');
  if (t === 'config') return irPara('config', txt(it.secao || id || 'conta'));
  return irPara('arquivos', txt(it.caminho));
}

function copiarInline(bt, valor, timersCopia) {
  const texto = txt(valor);
  if (!texto) return;
  const orig = bt.textContent;
  const marcar = () => {
    bt.textContent = 'Copiado ✓';
    bt.setAttribute('data-copiado', '1');
    const id = setTimeout(() => {
      timersCopia.delete(id);
      bt.textContent = orig;
      bt.removeAttribute('data-copiado');
    }, 1500);
    timersCopia.add(id);
  };
  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    Promise.resolve(navigator.clipboard.writeText(texto)).then(marcar, () => {});
  } else {
    marcar();
  }
}

function chipAceitaTipo(chip, tipo, item = null) {
  if (chip === 'tudo') return true;
  if (chip === 'comandos') return ['acao', 'area', 'ir', 'config'].includes(tipo);
  if (chip === 'conversas') return ['conversa', 'tarefa', 'entrega'].includes(tipo);
  if (chip === 'equipe') return tipo === 'equipe';
  if (chip === 'conteudo') return ['drive', 'wiki', 'memoria', 'arquivo'].includes(tipo);
  if (chip === 'servidores') return tipo === 'servidor' || Boolean(item && item.deServidores);
  return true;
}

function deveBuscarRemoto(chip, termo, soConteudo) {
  if (ehSoApps()) return false;
  if (termo.length < 2) return false;
  if (soConteudo) return true;
  return chip === 'tudo' || chip === 'conteudo' || chip === 'conversas';
}

function coletarEntregas(orq) {
  if (!orq || typeof orq !== 'object') return [];
  const sub = orq.subidas && typeof orq.subidas === 'object' ? listaDe(orq.subidas, 'entregas') : [];
  const brutos = [...listaDe(orq, 'entregas'), ...sub];
  const vistos = new Set();
  const out = [];
  for (const e of brutos) {
    if (!e) continue;
    const id = txt(e.id || e.entrega || `${e.produto || ''}-${e.branch || ''}-${e.sha || ''}`);
    if (!id || vistos.has(id)) continue;
    vistos.add(id);
    out.push(e);
  }
  return out;
}

function coletarEquipe(orq) {
  const mapa = new Map();
  const porSlug = (slug, dados) => {
    const k = txt(slug).replace(/^@/, '');
    if (!k) return;
    const atual = mapa.get(k);
    mapa.set(k, {
      slug: k,
      nome: txt(dados.nome || (atual && atual.nome) || k),
      apoio: txt(dados.apoio || (atual && atual.apoio)),
      termos: `${txt(atual && atual.termos)} ${txt(dados.termos)}`.trim(),
      rodando: Boolean((atual && atual.rodando) || dados.rodando),
    });
  };
  for (const f of listaDe(orq || {}, 'funcionarios')) {
    if (!f) continue;
    const slug = f.slug || f.identificador || f.id;
    const papel = txt(f.cargo || f.papel || f.especialidade || f.setor);
    porSlug(slug, {
      nome: txt(f.nome || slug),
      apoio: papel || 'Equipe',
      termos: `${slug} ${f.nome || ''} ${f.cargo || ''} ${f.papel || ''} ${f.especialidade || ''} ${f.setor || ''}`,
      rodando: f.estado === 'rodando',
    });
  }
  for (const s of estado.sessoes.values()) {
    if (!s) continue;
    const fn = s.funcionario && typeof s.funcionario === 'object' ? s.funcionario : null;
    if (fn && (fn.slug || fn.nome)) {
      porSlug(fn.slug || fn.nome, {
        nome: txt(fn.nome || fn.slug),
        apoio: txt(fn.cargo || (s.estado === 'rodando' ? 'Rodando' : 'Filtrar na Caixa')),
        termos: `${fn.slug || ''} ${fn.nome || ''} ${fn.cargo || ''}`,
        rodando: s.estado === 'rodando',
      });
    } else if (s.agente) {
      porSlug(s.agente, {
        nome: txt(s.agente),
        apoio: s.estado === 'rodando' ? 'Rodando' : 'Filtrar na Caixa',
        termos: txt(s.agente),
        rodando: s.estado === 'rodando',
      });
    }
  }
  for (const n of estado.nos || []) {
    const ags = n && n.ultimo_estado && Array.isArray(n.ultimo_estado.agentes) ? n.ultimo_estado.agentes : [];
    for (const a of ags) {
      if (a && a.agente) porSlug(a.agente, { nome: txt(a.agente), apoio: 'Disponível no nó', termos: txt(a.agente), rodando: false });
    }
  }
  return [...mapa.values()].sort((a, b) => a.nome.localeCompare(b.nome));
}

function criarNavegadores(dep) {
  const irVista = (vista, sub = null) => {
    if (dep.fecharSessaoMovel) dep.fecharSessaoMovel();
    if (dep.navegar) dep.navegar(vista, true, sub);
    else irPara(vista, sub);
  };
  const abrirSess = (id, opcoes = {}) => {
    const sid = resolverIdSessao(txt(id));
    if (!sid) return;
    if (opcoes.aoLado && dep.abas && typeof dep.abas.abrir === 'function') {
      dep.abas.abrir({ tipo: 'sessao', sessao: sid, titulo: opcoes.titulo || sid, aoLado: true });
      return;
    }
    if (dep.abrirSessao) dep.abrirSessao(sid, dep.ancoraBusca);
    else abrirConversa(sid);
  };
  return { irVista, abrirSess };
}

/**
 * Abre a paleta unificada de busca rápida (Ctrl+K / Ctrl+Shift+K).
 * Sempre retorna o `<dialog>` de forma síncrona e abre sem animação (0ms).
 */
export function abrirPaletaUnificada(opcoes = {}) {
  const dep = opcoes.dep || {};
  const modoTudo = opcoes.modoTudo === true;
  const origemN3b = opcoes.origem === 'n3b';
  const inicial = String(opcoes.inicial || '');
  const soApps = ehSoApps();
  const { irVista, abrirSess } = criarNavegadores(dep);

  garantirCss('busca');

  const campo = h('input.campo.n3b-busca-campo', {
    type: 'search',
    placeholder: modoTudo
      ? 'Buscar em conversas, tarefas, Drive, Wiki, memória, arquivos e configurações'
      : 'Buscar, ir ou usar > @ # / !',
    'aria-label': modoTudo ? 'Buscar em tudo' : 'Buscar ou ir',
    autocomplete: 'off',
    role: 'combobox',
    'aria-expanded': 'true',
    'aria-autocomplete': 'list',
    'aria-controls': 'n3b-busca-res',
  });
  campo.value = inicial;

  const btLimpar = h('button.busca-limpar', {
    type: 'button',
    'aria-label': 'Limpar busca',
    title: 'Limpar busca',
    hidden: !inicial,
  }, '×');

  const chipsLista = soApps ? CHIPS_SO_APPS : CHIPS;
  let chipAtivo = 'tudo';
  let chipManual = false;
  let prefixoAnterior = '';
  const botoesChips = new Map();
  const barraChips = h('div.busca-chips', { role: 'group', 'aria-label': 'Filtrar tipo' },
    chipsLista.map(([id, rot]) => {
      const b = h('button.busca-chip', {
        type: 'button',
        'data-chip': id,
        'aria-pressed': id === chipAtivo ? 'true' : 'false',
      }, rot);
      b.addEventListener('click', () => {
        const parsed = interpretarPrefixo(campo.value);
        if (parsed.prefixo) campo.value = parsed.termo;
        chipAtivo = id;
        chipManual = true;
        sincronizarChips();
        btLimpar.hidden = !campo.value;
        desenhar();
        agendarRemoto();
        try { campo.focus(); } catch { /* noop */ }
      });
      botoesChips.set(id, b);
      return b;
    }));

  const sincronizarChips = () => {
    for (const [id, b] of botoesChips) b.setAttribute('aria-pressed', id === chipAtivo ? 'true' : 'false');
  };

  const res = h('div.busca-grupos.n3b-busca-res', {
    id: 'n3b-busca-res',
    role: 'listbox',
    'aria-label': 'Resultados',
  });

  const dicas = h('div.busca-dicas', { 'aria-hidden': 'true' },
    !soApps ? h('span.busca-dica', h('kbd', '>'), 'comandos') : null,
    !soApps ? h('span.busca-dica', h('kbd', '@'), 'equipe') : null,
    !soApps ? h('span.busca-dica', h('kbd', '#'), 'conversas') : null,
    !soApps ? h('span.busca-dica', h('kbd', '/'), 'Drive & Wiki') : null,
    !soApps ? h('span.busca-dica', h('kbd', '!'), 'servidores') : null,
    h('span.busca-dica', h('kbd', '↵'), 'abrir'),
    h('span.busca-dica', h('kbd', 'Esc'), 'fechar'));

  let dlg = null;
  let fechado = false;
  let idxAtivo = 0;
  let opcoesAtuais = [];
  let chaveConsultaAtual = '';
  let seq = 0;
  let tmr = null;
  let ctlRemoto = null;
  let remoto = { termo: '', carregando: false, resultados: [], aviso: null };
  const timersCopia = new Set();

  const limparTimers = () => {
    fechado = true;
    seq += 1;
    clearTimeout(tmr);
    tmr = null;
    if (ctlRemoto) { ctlRemoto.abort(); ctlRemoto = null; }
    for (const id of timersCopia) clearTimeout(id);
    timersCopia.clear();
  };

  const acoesBase = [
    ...(!soApps ? [
      { id: 'ac-novo', rotulo: 'Novo pedido', apoio: 'Ir para Caixa e focar compositor', fn: () => (dep.irNovoPedido ? dep.irNovoPedido() : irVista('caixa')) },
      { id: 'ac-ideias', rotulo: 'Fazer brainstorming pra mim', apoio: 'Ideias e rotinas personalizadas (/ideias)', fn: () => irVista('ideias', 'para-voce') },
      { id: 'ac-tudo', rotulo: 'Buscar em tudo', apoio: 'Conversas, tarefas, Drive, Wiki e memória (Ctrl+Shift+K)', fn: () => abrirPaletaUnificada({ dep, modoTudo: true, inicial: interpretarPrefixo(campo.value).termo }) },
      { id: 'ac-aba', rotulo: 'Nova aba', apoio: 'Alt+T', fn: () => dep.abas && dep.abas.abrir({ tipo: 'nova', titulo: 'Nova aba' }) },
      { id: 'ac-lat', rotulo: 'Alternar painel lateral', apoio: 'Arquivos / Conversas (Ctrl+\\)', fn: () => dep.painelLat && dep.painelLat.alternar('arquivos') },
      { id: 'ac-esp', rotulo: 'Espaços salvos', apoio: 'Salvar ou restaurar arranjo de abas', fn: () => dep.abrirEspacos && dep.abrirEspacos() },
    ] : []),
    { id: 'ac-rail', rotulo: 'Recolher/expandir menu lateral', apoio: 'Ctrl+B', fn: () => dep.sidebar && dep.sidebar.alternarRail() },
    ...(!soApps ? [{ id: 'ac-maq', rotulo: 'Ir para Máquinas', apoio: 'Conexões › Máquinas', fn: () => irVista('conexoes', 'maquinas') }] : []),
    { id: 'ac-pub', rotulo: 'Ir para Páginas publicadas', apoio: 'Páginas publicadas (/apps/publicados)', fn: () => irVista('apps', 'publicados') },
    { id: 'ac-passkey', rotulo: 'Passkeys e 2FA', apoio: 'Configurações › Conta (Passkey, verificação em dois passos, senha)', termos: 'passkey webauthn totp biometria seguranca senha', fn: () => irVista('config', 'conta') },
    ...(dep.alternarTemaClaroEscuro ? [{ id: 'ac-tema', rotulo: 'Alternar tema claro/escuro', apoio: `Agora: ${dep.temaEfetivo ? dep.temaEfetivo() : ''}`, fn: () => dep.alternarTemaClaroEscuro() }] : []),
    ...(!soApps && estado.eu && estado.eu.tipo_ator === 'pessoa' && dep.iniciarPareamento
      ? [{ id: 'ac-parear', rotulo: 'Parear máquina', apoio: 'Gerar código de pareamento', fn: () => dep.iniciarPareamento() }]
      : []),
  ];

  const vistasLista = Array.isArray(dep.vistasLista) && dep.vistasLista.length
    ? dep.vistasLista
    : Object.keys(ROTULOS_VISTAS_PADRAO);
  const rotulosVistas = dep.rotulosVistas || ROTULOS_VISTAS_PADRAO;
  const rotas = dep.rotas || ROTAS_PADRAO;
  const vistasVisiveis = soApps ? vistasLista.filter((v) => ['apps', 'config', 'porti'].includes(v)) : vistasLista;
  const irParaBase = vistasVisiveis.map((v) => ({
    vista: v,
    rotulo: v === 'conexoes' ? 'Conexões › Máquinas' : v === 'config' ? 'Configurações › Conta' : (rotulosVistas[v] || v),
    apoio: rotas[v] || '',
  }));

  const marcarAtivo = (rolar = false) => {
    if (!opcoesAtuais.length) {
      campo.removeAttribute('aria-activedescendant');
      return;
    }
    idxAtivo = ((idxAtivo % opcoesAtuais.length) + opcoesAtuais.length) % opcoesAtuais.length;
    opcoesAtuais.forEach((op, i) => {
      const ativo = i === idxAtivo;
      op.btn.classList.toggle('ativo', ativo);
      op.btn.setAttribute('aria-selected', ativo ? 'true' : 'false');
      op.li.classList.toggle('ativa', ativo);
    });
    const atual = opcoesAtuais[idxAtivo];
    campo.setAttribute('aria-activedescendant', atual.btn.id);
    if (rolar && typeof atual.btn.scrollIntoView === 'function') {
      atual.btn.scrollIntoView({ block: 'nearest' });
    }
  };

  const coletarServidores = () => {
    const lista = itensPaletaServidores(storeServidores, {
      aoAbrirPainel: () => irVista('conexoes', 'servidores'),
      aoAbrirModal: () => irVista('conexoes', 'servidores'),
      aoAbrirDetalhe: (_s, info) => irVista('conexoes', info && info.ehNo ? 'maquinas' : 'servidores'),
      aoAbrirTerminal: () => irVista('terminal'),
      aoAbrirSftp: () => irVista('arquivos'),
    });
    const nosExistentes = new Set(lista.filter((x) => x.ehNo).map((x) => x.id));
    for (const n of estado.nos || []) {
      if (!n) continue;
      const idNo = txt(n.no || n.id || n.nome);
      const chave = `srv-no-${idNo}`;
      if (nosExistentes.has(chave)) continue;
      const est = txt(n.estado_conexao || n.estado, 'offline');
      lista.push({
        id: chave,
        grupo: 'Servidores',
        tipo: 'servidor',
        servidor: n,
        ehNo: true,
        host: txt(n.maquina || n.host),
        estado: est,
        rotulo: `${txt(n.nome || n.maquina || n.no, idNo)} (Nó)`,
        apoio: `${est} · Nó`,
        termos: [idNo, n.nome, n.maquina, n.host, 'no', 'maquina', 'computador', est].filter(Boolean).join(' '),
        acao: () => irVista('conexoes', 'maquinas'),
      });
    }
    return lista;
  };

  const coletarLocais = (chip, qNorm, modoRemotoPuro) => {
    const grupos = new Map();
    const empurrar = (tipo, item) => {
      if (!chipAceitaTipo(chip, tipo, item)) return;
      if (!grupos.has(tipo)) grupos.set(tipo, []);
      grupos.get(tipo).push(item);
    };

    if (!modoRemotoPuro) {
      for (const a of acoesBase) {
        if (!casaTermos(`${a.rotulo} ${a.apoio} ${a.termos || ''}`, qNorm)) continue;
        empurrar('acao', {
          chave: a.id,
          tipo: 'acao',
          iconeNome: 'ideias',
          titulo: a.rotulo,
          meta: a.apoio,
          executar: a.fn,
        });
      }

      const areasDisp = (estado.areas || []).filter((a) => a && !a.arquivada && casaTermos(`${a.nome} ${a.id}`, qNorm));
      if (areasDisp.length > 1) {
        for (const a of areasDisp) {
          empurrar('area', {
            chave: `area:${a.id}`,
            tipo: 'area',
            corArea: a.cor,
            titulo: txt(a.nome || a.id),
            meta: a.id === estado.areaAtiva ? 'Ativa' : 'Trocar área',
            executar: () => dep.trocarArea && dep.trocarArea(a.id),
          });
        }
      }

      for (const x of irParaBase) {
        if (!casaTermos(`${x.rotulo} ${x.apoio} ${x.vista}`, qNorm)) continue;
        empurrar('ir', {
          chave: `ir:${x.vista}`,
          tipo: 'ir',
          iconeNome: 'externo',
          titulo: x.rotulo,
          meta: x.apoio,
          executar: () => irVista(x.vista),
        });
      }
    }

    if (!soApps) {
      const atalhosCfg = buscarAtalhosConfig(qNorm);
      for (const c of atalhosCfg) {
        if (!modoRemotoPuro && c.secao === 'conta' && acoesBase.some((a) => a.id === 'ac-passkey' && casaTermos(`${a.rotulo} ${a.apoio} ${a.termos || ''}`, qNorm))) {
          continue;
        }
        empurrar('config', {
          chave: `cfg:${c.id}`,
          tipo: 'config',
          iconeNome: 'config',
          titulo: c.titulo,
          apoio: c.trecho,
          executar: () => (dep.navegar ? irVista('config', c.secao) : abrirResultado(c)),
        });
      }
    }

    if (!soApps && !modoRemotoPuro) {
      const limiteConv = qNorm ? 12 : 6;
      const vistosSess = new Set();
      let qtdConv = 0;
      for (const s of ordenarSessoes([...estado.sessoes.values()])) {
        if (qtdConv >= limiteConv) break;
        const sid = txt(s && s.sessao);
        const cid = s && s.conversa_id != null ? String(s.conversa_id) : '';
        const alvo = `${textoBusca(s)} ${sid} ${cid}`;
        if (!casaTermos(alvo, qNorm)) continue;
        if (sid) vistosSess.add(sid);
        const tit = txt(s.titulo) || resumoPasta(s.pasta) || sid;
        const sec = [];
        if (dep.abas && sid) sec.push({ rotulo: 'Ao lado', fn: () => abrirSess(sid, { aoLado: true, titulo: tit }) });
        if (sid) sec.push({ rotulo: 'Copiar ID', copiar: cid || sid });
        empurrar('conversa', {
          chave: `conv:${sid || cid}`,
          tipo: 'conversa',
          avatar: { nome: txt(s.agente) || sid, estado: s.estado },
          dataSessao: sid,
          titulo: tit,
          meta: ROTULO_ESTADO[s.estado] || '',
          executar: () => abrirSess(sid, { titulo: tit }),
          acaoAlt: dep.abas && sid ? () => abrirSess(sid, { aoLado: true, titulo: tit }) : null,
          secundarias: sec,
        });
        qtdConv++;
      }

      const convsOrq = estado.orqEstado && Array.isArray(estado.orqEstado.conversas) ? estado.orqEstado.conversas : [];
      for (const c of convsOrq) {
        if (qtdConv >= limiteConv) break;
        if (!c) continue;
        const sid = resolverIdSessao(txt(c.sessao || c.id));
        if (sid && vistosSess.has(sid)) continue;
        const cid = c.id != null ? String(c.id) : '';
        const tit = txt(c.titulo || c.assunto || `Conversa #${cid || sid}`);
        if (!casaTermos(`${tit} ${sid} ${cid} ${txt(c.funcionario_slug)} ${txt(c.funcionario_nome)}`, qNorm)) continue;
        empurrar('conversa', {
          chave: `conv:${sid || cid}`,
          tipo: 'conversa',
          iconeNome: 'conversas',
          dataSessao: sid,
          titulo: tit,
          meta: txt(c.situacao || c.estado),
          executar: () => (sid ? abrirSess(sid, { titulo: tit }) : irVista('conversas')),
          secundarias: (cid || sid) ? [{ rotulo: 'Copiar ID', copiar: cid || sid }] : [],
        });
        qtdConv++;
      }

      const limiteEq = qNorm ? 12 : 6;
      for (const ag of coletarEquipe(estado.orqEstado).filter((a) => casaTermos(`@${a.slug} ${a.nome} ${a.apoio} ${a.termos}`, qNorm)).slice(0, limiteEq)) {
        empurrar('equipe', {
          chave: `eq:${ag.slug}`,
          tipo: 'equipe',
          avatar: { nome: ag.nome || ag.slug, estado: ag.rodando ? 'rodando' : 'livre' },
          titulo: ag.nome !== ag.slug ? `${ag.nome} (@${ag.slug})` : ag.slug,
          meta: ag.rodando ? 'Rodando' : ag.apoio,
          executar: () => {
            irVista('caixa');
            if (dep.vistas && dep.vistas.caixa && typeof dep.vistas.caixa.filtrarPorAgente === 'function') {
              dep.vistas.caixa.filtrarPorAgente(ag.slug);
            }
          },
          secundarias: [{ rotulo: 'Copiar @', copiar: `@${ag.slug}` }],
        });
      }

      if (chip === 'tudo' || chip === 'conversas' || qNorm) {
        for (const e of coletarEntregas(estado.orqEstado)) {
          const sha = txt(e.sha);
          const shaCurto = sha ? sha.slice(0, 10) : '';
          const tit = txt(e.muda || e.titulo || `${txt(e.produto)} ${txt(e.branch)}`).trim() || `Entrega #${txt(e.id)}`;
          const alvo = `${e.id || ''} ${tit} ${e.produto || ''} ${e.repo || ''} ${e.branch || ''} ${sha} ${e.estado || ''}`;
          if (!casaTermos(alvo, qNorm)) continue;
          const sec = sha ? [{ rotulo: 'Copiar SHA', copiar: shaCurto }] : [];
          empurrar('entrega', {
            chave: `ent:${txt(e.id || shaCurto)}`,
            tipo: 'entrega',
            iconeNome: 'subir',
            titulo: tit,
            apoio: [txt(e.produto), txt(e.branch) && `${txt(e.branch)}${shaCurto ? `@${shaCurto}` : ''}`].filter(Boolean).join(' · '),
            meta: txt(e.estado),
            executar: () => irVista('subir', txt(e.estado) === 'no_ar' ? 'no-ar' : 'esperando'),
            secundarias: sec,
          });
        }

        const orqItens = estado.orqEstado && Array.isArray(estado.orqEstado.itens) ? estado.orqEstado.itens : [];
        const orqTarefas = estado.orqEstado && Array.isArray(estado.orqEstado.tarefas) ? estado.orqEstado.tarefas : [];
        if (qNorm) {
          for (const it of orqItens) {
            if (!it) continue;
            const tit = txt(it.titulo || it.texto || it.conversa_titulo || `Pedido #${txt(it.id)}`);
            if (!casaTermos(`${it.id || ''} ${tit} ${it.quem || ''} ${it.funcionario_slug || ''} ${it.situacao || ''}`, qNorm)) continue;
            const sid = resolverIdSessao(txt(it.sessao || it.conversa_id));
            empurrar('tarefa', {
              chave: `orq:${txt(it.id)}`,
              tipo: 'tarefa',
              iconeNome: 'caixa',
              titulo: tit,
              meta: txt(it.situacao || 'Pedido'),
              executar: () => (sid ? abrirSess(sid, { titulo: tit }) : irVista('caixa')),
              secundarias: it.id != null ? [{ rotulo: 'Copiar ID', copiar: String(it.id) }] : [],
            });
          }
          for (const tf of orqTarefas) {
            if (!tf) continue;
            const tit = txt(tf.titulo || tf.nome || `Tarefa #${txt(tf.id)}`);
            if (!casaTermos(`${tf.id || ''} ${tit} ${tf.descricao || ''} ${tf.estado || ''} ${tf.dono || ''}`, qNorm)) continue;
            empurrar('tarefa', {
              chave: `tf:${txt(tf.id || tit)}`,
              tipo: 'tarefa',
              iconeNome: 'agenda',
              titulo: tit,
              meta: txt(tf.estado || tf.status || 'Tarefa'),
              executar: () => irVista('agenda', 'tarefas'),
            });
          }
        }
      }

      const limiteSrv = qNorm ? 12 : 6;
      let qtdSrv = 0;
      for (const s of coletarServidores()) {
        const tipoItem = s.tipo === 'ir' ? 'ir' : s.tipo === 'acao' ? 'acao' : 'servidor';
        if (tipoItem === 'servidor' && qtdSrv >= limiteSrv) continue;
        if (!casaTermos(`${s.rotulo} ${s.apoio || ''} ${s.termos || ''}`, qNorm)) continue;
        const sec = [];
        if (s.acaoTerminal) sec.push({ rotulo: 'Terminal', fn: s.acaoTerminal });
        if (s.acaoArquivos) sec.push({ rotulo: 'Arquivos', fn: s.acaoArquivos });
        if (s.host) sec.push({ rotulo: 'Copiar host', copiar: s.host });
        empurrar(tipoItem, {
          chave: s.id || `srv:${s.rotulo}`,
          tipo: tipoItem,
          deServidores: true,
          iconeNome: tipoItem === 'servidor' ? 'nos' : (tipoItem === 'ir' ? 'externo' : 'ideias'),
          titulo: s.rotulo,
          meta: s.apoio || '',
          executar: () => s.acao && s.acao(),
          secundarias: sec,
        });
        if (tipoItem === 'servidor') qtdSrv++;
      }
    }

    return grupos;
  };

  const montarItemDom = (item, idx) => {
    const btnId = `cp-busca-op-${idx}`;
    const btn = h('button.fantasma.busca-item.n3b-busca-item', {
      id: btnId,
      type: 'button',
      role: 'option',
      'aria-selected': 'false',
      'data-tipo': item.tipo,
      'data-idx': String(idx),
      ...(item.dataSessao ? { 'data-sessao': item.dataSessao } : {}),
    });

    if (item.corArea) {
      btn.append(h('span.area-cor', { 'data-cor-area': item.corArea, 'aria-hidden': 'true' }));
    } else if (item.avatar) {
      btn.append(criarAvatar(item.avatar.nome, item.avatar.estado || 'livre', 'p'));
    } else {
      btn.append(icone(item.iconeNome || (META_GRUPOS[item.tipo] && META_GRUPOS[item.tipo][1]) || 'arquivo'));
    }

    const blocoTxt = h('span.n3b-busca-txt',
      T(item.titulo, '—', 'strong'),
      item.apoio ? T(item.apoio, '', 'span.apoio') : null);
    btn.append(blocoTxt);
    if (item.meta) btn.append(h('span.apoio.busca-item-meta', item.meta));

    const executar = () => {
      registrarRecente(item);
      if (dlg) dlg.close();
      if (typeof item.executar === 'function') item.executar();
    };

    btn.addEventListener('click', executar);
    btn.addEventListener('mousemove', () => {
      if (idxAtivo !== idx) {
        idxAtivo = idx;
        marcarAtivo(false);
      }
    });

    const secLista = Array.isArray(item.secundarias) ? item.secundarias.filter(Boolean) : [];
    const acoesSec = secLista.length
      ? h('span.busca-acoes-sec', { role: 'presentation' },
        secLista.map((sec) => {
          const sb = h('button.busca-acao-sec', { type: 'button', tabindex: '-1' }, sec.rotulo);
          sb.addEventListener('click', (e) => {
            if (typeof e.stopPropagation === 'function') e.stopPropagation();
            if (sec.copiar !== undefined) {
              copiarInline(sb, sec.copiar, timersCopia);
            } else if (typeof sec.fn === 'function') {
              registrarRecente(item);
              if (dlg) dlg.close();
              sec.fn();
            }
          });
          return sb;
        }))
      : null;

    const li = h('li.busca-linha', { role: 'presentation' }, btn, acoesSec);
    return { btn, li, item, executar, acaoAlt: item.acaoAlt || null };
  };

  const desenhar = () => {
    const { prefixo, termo } = interpretarPrefixo(campo.value);
    const qNorm = normBusca(termo);
    const modoRemotoPuro = origemN3b && !prefixo && !chipManual;
    const chaveConsulta = `${chipAtivo}|${prefixo}|${qNorm}|${modoRemotoPuro ? 'r' : 'u'}`;
    const mudouConsulta = chaveConsulta !== chaveConsultaAtual;
    if (mudouConsulta) idxAtivo = 0;
    chaveConsultaAtual = chaveConsulta;

    const grupos = new Map();
    const adicionarGrupo = (tipo, lista) => {
      if (!lista || !lista.length) return;
      if (!grupos.has(tipo)) grupos.set(tipo, []);
      grupos.get(tipo).push(...lista);
    };

    // Recentes no topo quando campo vazio na visão Tudo.
    if (!termo && !prefixo && chipAtivo === 'tudo' && recentesMemoria.length) {
      adicionarGrupo('recente', recentesMemoria);
    }

    const locais = coletarLocais(chipAtivo, qNorm, modoRemotoPuro);
    for (const [tipo, l] of locais) adicionarGrupo(tipo, l);

    // Mescla resultados remotos do termo atual.
    const buscarRem = deveBuscarRemoto(chipAtivo, termo, modoRemotoPuro);
    if (buscarRem && remoto.termo === termo && remoto.resultados.length) {
      const vistosChave = new Set([...grupos.values()].flat().map((x) => x.chave));
      for (const it of remoto.resultados) {
        const tipo = txt(ler(it, 'tipo', 'fonte'));
        if (!TIPOS_BUSCA[tipo] || !chipAceitaTipo(chipAtivo, tipo)) continue;
        const id = txt(ler(it, 'id', 'ref'));
        const ch = tipo === 'conversa' ? `conv:${id}` : `${tipo}:${id || txt(it.caminho)}`;
        if (vistosChave.has(ch)) continue;
        vistosChave.add(ch);
        const sec = [];
        if (tipo === 'conversa' && id) {
          if (dep.abas) sec.push({ rotulo: 'Ao lado', fn: () => abrirSess(id, { aoLado: true, titulo: txt(ler(it, 'titulo', 'nome')) }) });
          sec.push({ rotulo: 'Copiar ID', copiar: id });
        } else if (it.caminho) {
          sec.push({ rotulo: 'Copiar caminho', copiar: txt(it.caminho) });
        }
        adicionarGrupo(tipo, [{
          chave: ch,
          tipo,
          iconeNome: TIPOS_BUSCA[tipo][1],
          titulo: txt(ler(it, 'titulo', 'nome'), '—'),
          apoio: txt(it.trecho),
          meta: it.quando || it.atualizado_em ? quando(it.quando || it.atualizado_em) : '',
          executar: () => (tipo === 'conversa' && dep.abrirSessao ? abrirSess(id, { titulo: txt(ler(it, 'titulo', 'nome')) }) : abrirResultado(it)),
          acaoAlt: tipo === 'conversa' && dep.abas && id ? () => abrirSess(id, { aoLado: true, titulo: txt(ler(it, 'titulo', 'nome')) }) : null,
          secundarias: sec,
        }]);
      }
    }

    opcoesAtuais = [];
    const blocos = [];
    const ordem = modoRemotoPuro
      ? [...Object.keys(TIPOS_BUSCA)]
      : ORDEM_GRUPOS;

    for (const tipo of ordem) {
      const lista = grupos.get(tipo);
      if (!lista || !lista.length) continue;
      const [rotGrupo] = META_GRUPOS[tipo] || [tipo];
      const lis = lista.map((item) => {
        const reg = montarItemDom(item, opcoesAtuais.length);
        opcoesAtuais.push(reg);
        return reg.li;
      });
      blocos.push(h('section.busca-grupo.n3b-busca-grupo', { 'data-tipo': tipo },
        h('h3', rotGrupo, h('span.n3b-seg-n', String(lista.length))),
        h('ul.busca-lista', { role: 'presentation' }, lis)));
    }

    if (buscarRem && remoto.carregando && remoto.termo === termo) {
      res.setAttribute('aria-busy', 'true');
      blocos.push(h('div.busca-esq-grupo', { role: 'status', 'aria-label': 'Buscando em tudo…' },
        h('div.busca-esq-linha'),
        h('div.busca-esq-linha'),
        h('div.busca-esq-linha')));
    } else {
      res.removeAttribute('aria-busy');
    }

    if (buscarRem && remoto.aviso && remoto.termo === termo && !remoto.carregando) {
      blocos.push(h('p.apoio.busca-vazio', remoto.aviso));
    }

    if (!blocos.length) {
      let msgVazio = 'Nenhum resultado encontrado.';
      if (modoRemotoPuro && termo.length < 2) {
        msgVazio = 'Digite ao menos 2 letras. Dica: > comandos, @ equipe, # conversas, / Drive & Wiki, ! servidores.';
      } else if (chipAtivo === 'conteudo' && termo.length < 2) {
        msgVazio = 'Digite ao menos 2 letras para buscar em Drive, Wiki, Memória e Arquivos.';
      }
      blocos.push(h('p.apoio.busca-vazio', msgVazio));
    }

    limpar(res, ...blocos);
    if (!mudouConsulta && idxAtivo >= opcoesAtuais.length) idxAtivo = Math.max(0, opcoesAtuais.length - 1);
    marcarAtivo(false);
  };

  const rodarRemoto = async (termoAlvo) => {
    if (fechado || (dlg && !dlg.isConnected)) return;
    const minha = ++seq;
    if (ctlRemoto) { ctlRemoto.abort(); ctlRemoto = null; }
    const { prefixo } = interpretarPrefixo(campo.value);
    const modoRemotoPuro = origemN3b && !prefixo && !chipManual;
    if (!deveBuscarRemoto(chipAtivo, termoAlvo, modoRemotoPuro)) {
      remoto = { termo: '', carregando: false, resultados: [], aviso: null };
      desenhar();
      return;
    }
    const ctl = typeof AbortController === 'function' ? new AbortController() : null;
    ctlRemoto = ctl;
    remoto = { termo: termoAlvo, carregando: true, resultados: [], aviso: null };
    desenhar();
    try {
      const { dados } = await pegar(
        `/api/v1/busca${qs({ q: termoAlvo, limite: 40, area: estado.areaAtiva })}`,
        ctl ? ctl.signal : undefined,
      );
      if (fechado || minha !== seq) return;
      remoto = {
        termo: termoAlvo,
        carregando: false,
        resultados: listaDe(dados, 'resultados', 'itens'),
        aviso: null,
      };
      desenhar();
    } catch (e) {
      if (fechado || minha !== seq || (e && e.name === 'AbortError')) return;
      const msg = ehFaltando(e) ? 'A busca geral ainda não está ligada neste servidor.' : txt(e && e.message, 'Não deu pra buscar.');
      remoto = { termo: termoAlvo, carregando: false, resultados: [], aviso: msg };
      desenhar();
    }
  };

  const agendarRemoto = (imediato = false) => {
    clearTimeout(tmr);
    tmr = null;
    if (fechado || (dlg && !dlg.isConnected)) return;
    const { prefixo, termo } = interpretarPrefixo(campo.value);
    const modoRemotoPuro = origemN3b && !prefixo && !chipManual;
    if (!deveBuscarRemoto(chipAtivo, termo, modoRemotoPuro)) {
      seq += 1;
      if (ctlRemoto) { ctlRemoto.abort(); ctlRemoto = null; }
      remoto = { termo: '', carregando: false, resultados: [], aviso: null };
      desenhar();
      return;
    }
    if (imediato) {
      rodarRemoto(termo);
    } else {
      tmr = setTimeout(() => rodarRemoto(termo), DEBOUNCE_REMOTO_MS);
    }
  };

  const aoEntrada = () => {
    const { prefixo, chip } = interpretarPrefixo(campo.value);
    if (prefixo && chip && !soApps) {
      chipAtivo = chip;
      chipManual = false;
    } else if (prefixoAnterior && !prefixo && !chipManual) {
      chipAtivo = 'tudo';
    }
    prefixoAnterior = prefixo;
    sincronizarChips();
    btLimpar.hidden = !campo.value;
    desenhar();
    agendarRemoto(false);
  };

  btLimpar.addEventListener('click', () => {
    campo.value = '';
    prefixoAnterior = '';
    chipAtivo = 'tudo';
    chipManual = false;
    sincronizarChips();
    btLimpar.hidden = true;
    agendarRemoto(false);
    try { campo.focus(); } catch { /* noop */ }
  });

  campo.addEventListener('input', aoEntrada);

  const eventosTratados = new WeakSet();
  const tratarTeclado = (e) => {
    if (fechado || e.isComposing || e.defaultPrevented || eventosTratados.has(e)) return;
    eventosTratados.add(e);
    if (e.key === 'ArrowDown') {
      if (!opcoesAtuais.length) return;
      e.preventDefault();
      idxAtivo += 1;
      marcarAtivo(true);
    } else if (e.key === 'ArrowUp') {
      if (!opcoesAtuais.length) return;
      e.preventDefault();
      idxAtivo -= 1;
      marcarAtivo(true);
    } else if (e.key === 'Home') {
      if (!opcoesAtuais.length) return;
      e.preventDefault();
      idxAtivo = 0;
      marcarAtivo(true);
    } else if (e.key === 'End') {
      if (!opcoesAtuais.length) return;
      e.preventDefault();
      idxAtivo = opcoesAtuais.length - 1;
      marcarAtivo(true);
    } else if (e.key === 'Enter') {
      if (e.target && e.target.classList && e.target.classList.contains('busca-acao-sec')) return;
      const atual = opcoesAtuais[idxAtivo];
      if (!atual) return;
      e.preventDefault();
      if (e.altKey && typeof atual.acaoAlt === 'function') {
        registrarRecente(atual.item);
        if (dlg) dlg.close();
        atual.acaoAlt();
      } else {
        atual.executar();
      }
    }
  };

  dlg = abrirDialogo({
    titulo: modoTudo ? 'Buscar em tudo' : 'Buscar ou ir',
    rotulo: modoTudo ? 'Buscar em tudo' : 'Buscar ou ir',
    classe: 'busca.n3b-dlg-busca',
    corpo: [h('div.busca-paleta.n3b-dlg-corpo',
      h('div.busca-topo', campo, btLimpar),
      barraChips,
      res,
      dicas)],
    aoFechar: limparTimers,
  });

  campo.addEventListener('keydown', tratarTeclado);
  dlg.addEventListener('keydown', tratarTeclado);

  // Sincroniza prefixo se aberto já com texto inicial (ex.: '/orcamento', '@front', '!vps').
  if (inicial) {
    const { prefixo, chip } = interpretarPrefixo(inicial);
    if (prefixo && chip && !soApps) {
      chipAtivo = chip;
      prefixoAnterior = prefixo;
      sincronizarChips();
    }
  }
  desenhar();
  if (inicial) agendarRemoto(true);
  try { campo.focus(); } catch { /* noop */ }
  return dlg;
}

/** Mantém assinatura compatível com chamadores de N3-B (`Ctrl+Shift+K`). */
export function abrirBusca(inicial = '') {
  return abrirPaletaUnificada({ modoTudo: true, origem: 'n3b', inicial });
}
