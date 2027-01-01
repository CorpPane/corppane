// Subir N3-B (W-61): Esperando agrupado por projeto (uma subida por projeto), verificações,
// Retirar com motivo, "Sem entrega declarada"; Subindo com etapas em <progress> e fiscal contra a
// mediana; No ar com latência +10 min/+75 min/+24 h e Reverter; Como sobe (política, S-24):
// ligar/desligar a subida automática, modo sem ou com migration e a faixa do modo em Esperando.
// Chamado pela VistaSubir (orq-subir.js), que segue dona da carga e do aprovar/lote.
// Rotas que faltam no servidor ficam em ROTAS-FALTANDO-N3B.md (/api/v1/subir/*).

import { abrirDialogo, confirmar } from '../dialogos.js';
import { estado, podeEscrever, podeMudarEmpresa, logado, aindaValido, vistaVisivel, sinalAreaAtual } from '../estado.js';
import { ErroApi, mensagemAmigavel } from '../api.js';
import {
  garantirCss, noInicio, antesDe, ler, listaDe, num, quando, dataHoraCurta, paraMs, T, ehPessoa, pegar, mandar, enc, ehFaltando,
  acaoIdem, segmentado, rotulado, campoArea, menuMais, avatarDe, seloEstado, copiar, linkConversa,
  abrirConversa, irPara, pedidoNaCaixa, barra, h, botao, limpar, icone, txt, avisar, blocoErroN3b, podeDecidir,
} from './n3b-base.js';
import { botaoPedirIa, pedidoLigarRecurso } from './pedir-ia.js';
import { resolverIdSessao } from './sessao-id.js';

export const ETAPAS_SUBIDA = [
  ['integracao', 'Integração na principal'],
  ['preflight', 'Verificação prévia'],
  ['deploy', 'Deploy'],
  ['conferencia', 'Conferência em produção'],
  ['latencia', 'Latência +10 min'],
];

// ---------- Política de subida (GET/PUT /api/v1/subir/politica) ----------

/** Modos da subida automática no contrato da rota (o domínio guarda '', 'sem-migracao' e 'todas'). */
export const MODOS_AUTO = [
  ['desligada', 'Desligada'],
  ['sem_migracao', 'Sem migration'],
  ['com_migracao', 'Com e sem migration'],
];
/** Quando a entrega passa por outro modelo antes de subir (o domínio guarda '', 'migracao' e 'risco'). */
export const REVISAO_CRUZADA = [
  ['nunca', 'Nunca'],
  ['com_migracao', 'Só com migration'],
  ['risco_medio_alto', 'Migration e risco médio/alto'],
];
const REVISAO_PADRAO = 'com_migracao';
// Valor cru do domínio, se a rota o devolver sem traduzir: só lido, nunca mandado.
const CRU_MODO = { '': 'desligada', 'sem-migracao': 'sem_migracao', todas: 'com_migracao' };
const CRU_REVISAO = { '': 'nunca', migracao: 'com_migracao', risco: 'risco_medio_alto' };
const traduzir = (mapa, v) => (typeof v !== 'string' ? '?' : Object.hasOwn(mapa, v) ? mapa[v] : v);
const rotuloDe = (lista, id) => (lista.find(([k]) => k === id) || [])[1] || '';
const ehLigada = (modo) => modo === 'sem_migracao' || modo === 'com_migracao';

/**
 * A política como a tela usa. Ausente: modo desligada, revisão só com migration e campo editável
 * (só `*_editavel: false` trava). `podeEditar` fica null quando o servidor não diz.
 */
export function lerPolitica(d) {
  const o = d && typeof d === 'object' ? (d.politica && typeof d.politica === 'object' ? d.politica : d) : {};
  const modo = ler(o, 'modo_automatico');
  const rev = ler(o, 'revisao_cruzada');
  const em = paraMs(ler(o, 'subida_auto_em'));
  const pe = ler(o, 'pode_editar');
  return {
    modo: modo === undefined ? 'desligada' : traduzir(CRU_MODO, modo),
    subidaAutoEm: Number.isFinite(em) && em > 0 ? em : null,
    semJanela: ler(o, 'sem_janela') === true,
    revisao: rev === undefined ? REVISAO_PADRAO : traduzir(CRU_REVISAO, rev),
    agenteRelease: ler(o, 'agente_release') === true,
    agenteReleaseEditavel: ler(o, 'agente_release_editavel') !== false,
    fiscal: ler(o, 'fiscal') === true,
    fiscalEditavel: ler(o, 'fiscal_editavel') !== false,
    podeEditar: typeof pe === 'boolean' ? pe : null,
    etag: txt(ler(o, 'etag', 'versao')),
  };
}

const temPolitica = (d) => !!d && typeof d === 'object'
  && ((d.politica && typeof d.politica === 'object') || ler(d, 'modo_automatico') !== undefined);

/** Ligar e mudar é decisão de pessoa: o `pode_editar` do servidor com área gravável; sem ele, só administrador. */
export function podeEditarPolitica(p) {
  if (!ehPessoa()) return false;
  return p && typeof p.podeEditar === 'boolean' ? p.podeEditar && podeEscrever() : podeMudarEmpresa();
}

const visivel = (vs) => !vs.raiz || vistaVisivel(vs.raiz);

/**
 * Lê a política uma vez por vista (Esperando e Como sobe). Escondida (L-01) ou sem pessoa (W-95), não
 * busca. A resposta só vale se, enquanto voava, a vista não foi zerada (sair, 401, troca de área) nem a
 * política dada por velha (`invalidarPolitica`), e `aoChegar` é de quem pediu por último: redesenha a
 * sub-vista que está na tela.
 */
export function garantirPolitica(vs, aoChegar) {
  const u = vs.n3b || (vs.n3b = {});
  if (aoChegar) u.polAoChegar = aoChegar;
  if (u.polSit || !logado() || !visivel(vs)) return u;
  const ger = estado.geracaoArea;
  const area = estado.areaAtiva;
  // Cada leitura leva um número: a que voava quando chegou o aviso de mudança não sobrescreve a seguinte.
  const seq = (u.polSeq = (u.polSeq || 0) + 1);
  const vale = () => vs.n3b === u && u.polSeq === seq && aindaValido(ger, area);
  u.polSit = 'carregando';
  pegar('/api/v1/subir/politica', sinalAreaAtual())
    .then(({ dados }) => {
      if (!vale()) return;
      u.politica = dados || {};
      u.polErro = null;
      u.polSit = 'ok';
    })
    .catch((e) => {
      if (!vale()) return;
      if (e && e.name === 'AbortError') { u.polSit = ''; return; }
      u.politica = null;
      u.polErro = e;
      u.polSit = ehFaltando(e) ? 'faltando' : 'erro';
    })
    .finally(() => { if (vale() && u.polSit && u.polAoChegar) u.polAoChegar(); });
  return u;
}

/**
 * Aviso `orq.atualizado` · `subir.politica_atualizada` (a política mudou noutra aba ou aparelho): a leitura
 * fica velha, a que voava é descartada e a próxima `garantirPolitica` relê; até lá, a tela segue com a
 * última política lida. Devolve true quando vale redesenhar já, e quem chama só faz isso com a vista na
 * tela e com pessoa (L-01 / W-95). Com um PUT desta tela voando, só anota: o `salvar` relê ao terminar.
 */
export function invalidarPolitica(vs) {
  const u = vs && vs.n3b;
  if (!u) return false;
  if (u.salvando) {
    u.polVelha = true;
    return false;
  }
  u.polSeq = (u.polSeq || 0) + 1;
  u.polSit = '';
  return true;
}

/** Texto do modo em vigor, como a faixa de Esperando e o selo de Como sobe o mostram. */
export function rotuloModo(modo) {
  if (modo === 'desligada') return 'Subida automática desligada';
  if (ehLigada(modo)) return `Subida automática ligada · ${modo === 'com_migracao' ? 'com migration' : 'sem migration'}`;
  return 'Subida automática em modo desconhecido';
}

export const STARTUP_OUTROS = Object.freeze({
  slug: '_outros',
  nome: 'Outros projetos',
  repos: [],
  regras: '',
  subida_auto: false,
});

const PREFIXO_AREA_SRV = /^.*\/areas\/[^/]+\//;
const PREFIXO_REPO_SEG = /^(?:produtos|apps|projetos)\//;
const ALIASES_SO = new Set([
  'so',
  'corppane',
  'orquestrador',
  'orquestrador-desktop',
  'orquestrador-nucleo',
  'painel',
  'agentes',
]);

function parsearReposStartup(v) {
  if (Array.isArray(v)) return v.map(txt).filter(Boolean);
  const s = txt(v);
  if (!s) return [];
  if (s.startsWith('[')) {
    try {
      const parsed = JSON.parse(s);
      if (Array.isArray(parsed)) return parsed.map(txt).filter(Boolean);
    } catch {
      return [];
    }
  }
  return s.split(',').map((x) => x.trim()).filter(Boolean);
}

function normChaveRepo(valor) {
  const s = txt(valor).toLowerCase().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  if (!s) return '';
  return ('/' + s).replace(PREFIXO_AREA_SRV, '').replace(/^\//, '').replace(PREFIXO_REPO_SEG, '');
}

function variantesChaveRepo(valor) {
  const base = normChaveRepo(valor);
  if (!base) return [];
  const out = new Set([base]);
  const partes = base.split('/').filter(Boolean);
  const ult = partes[partes.length - 1];
  if (ult) out.add(ult);
  return [...out];
}

export function normalizarStartups(dados, areaAtiva = '') {
  const brutos = listaDe(dados, 'startups', 'projetos');
  const norm = [];
  for (const s of brutos) {
    if (!s || typeof s !== 'object') continue;
    const ativa = ler(s, 'ativa');
    if (ativa === false || ativa === 0 || ativa === '0') continue;
    const slug = txt(ler(s, 'slug'));
    const nome = txt(ler(s, 'nome'), slug);
    if (!slug && !nome) continue;
    const autoVal = ler(s, 'subida_auto');
    norm.push({
      id: ler(s, 'id'),
      slug: slug || nome.toLowerCase(),
      nome,
      descricao: txt(ler(s, 'descricao')),
      area: txt(ler(s, 'area_trabalho', 'area')),
      pasta: txt(ler(s, 'cwd_padrao', 'pasta')),
      repos: parsearReposStartup(ler(s, 'repos')),
      regras: txt(ler(s, 'regras', 'regra_geral')),
      subida_auto: autoVal === true || Number(autoVal) === 1,
    });
  }
  const area = txt(areaAtiva);
  if (!area || !norm.some((x) => x.area === area)) return norm;
  return norm.filter((x) => !x.area || x.area === area);
}

function startupInfraDe(startups) {
  return startups.find((s) => s.slug === 'so-infra' || (s.repos || []).some((r) => {
    const n = normChaveRepo(r);
    return n === 'orquestrador' || n === 'painel' || n === 'agentes';
  })) || null;
}

export function resolverStartup(item, startups) {
  if (!Array.isArray(startups) || !startups.length) return null;
  if (!item || typeof item !== 'object') return STARTUP_OUTROS;

  const dir = txt(ler(item, 'startup_id', 'startup_slug', 'startup')).toLowerCase();
  if (dir) {
    const achou = startups.find((s) => String(s.id ?? '').toLowerCase() === dir
      || s.slug.toLowerCase() === dir
      || s.nome.toLowerCase() === dir);
    if (achou) return achou;
  }

  const tokens = new Set();
  for (const campo of [ler(item, 'produto'), ler(item, 'projeto'), ler(item, 'repo'), ler(item, 'pasta'), ler(item, 'cwd')]) {
    for (const v of variantesChaveRepo(campo)) tokens.add(v);
  }
  if (tokens.size) {
    const mapaChaves = startups.map((s) => {
      const chaves = new Set([s.slug.toLowerCase()]);
      for (const r of s.repos || []) {
        for (const v of variantesChaveRepo(r)) chaves.add(v);
      }
      const pastaBase = normChaveRepo(s.pasta);
      if (pastaBase && pastaBase !== 'trabalho' && pastaBase !== s.area.toLowerCase()) {
        for (const v of variantesChaveRepo(pastaBase)) chaves.add(v);
      }
      return [s, chaves];
    });
    for (const [s, chaves] of mapaChaves) {
      for (const t of tokens) {
        if (chaves.has(t)) return s;
      }
    }
    for (const [s, chaves] of mapaChaves) {
      for (const t of tokens) {
        for (const c of chaves) {
          if (c.length >= 6 && t.endsWith(`-${c}`)) return s;
        }
      }
    }
    for (const t of tokens) {
      if (ALIASES_SO.has(t)) {
        const infra = startupInfraDe(startups);
        if (infra) return infra;
      }
    }
  }

  const texto = `${txt(item.titulo)} ${txt(item.pedido)}`.toLowerCase();
  if (texto.trim()) {
    for (const s of startups) {
      const candidatos = [s.slug.toLowerCase()];
      for (const r of s.repos || []) {
        const v = normChaveRepo(r);
        const ult = v.split('/').pop();
        if (ult && ult.length >= 3) candidatos.push(ult);
      }
      for (const c of candidatos) {
        if (c.length < 2) continue;
        const esc = c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        if (new RegExp(`(^|[^a-z0-9])${esc}($|[^a-z0-9])`, 'i').test(texto)) return s;
      }
    }
  }

  return STARTUP_OUTROS;
}

export const projetoDe = (e) => txt(ler(e, 'produto', 'projeto', 'repo'), 'sem projeto');

/** Agrupa as entregas prontas por projeto e marca o projeto que já tem subida em curso. */
export function agruparPorProjeto(esperando, subindo = []) {
  const emCurso = new Set(subindo.filter((e) => txt(e.estado) === 'subindo').map(projetoDe));
  const grupos = new Map();
  for (const e of esperando) {
    const p = projetoDe(e);
    if (!grupos.has(p)) grupos.set(p, { projeto: p, emCurso: emCurso.has(p), entregas: [] });
    grupos.get(p).entregas.push(e);
  }
  return [...grupos.values()].sort((a, b) => a.projeto.localeCompare(b.projeto, 'pt-BR'));
}

function ordenarBucketsPorStartup(mapa, startups) {
  const ordem = new Map(startups.map((s, i) => [s.slug, i]));
  return [...mapa.values()].sort((a, b) => {
    if (a.slug === '_outros') return 1;
    if (b.slug === '_outros') return -1;
    const ia = ordem.has(a.slug) ? ordem.get(a.slug) : Number.MAX_SAFE_INTEGER;
    const ib = ordem.has(b.slug) ? ordem.get(b.slug) : Number.MAX_SAFE_INTEGER;
    if (ia !== ib) return ia - ib;
    return a.nome.localeCompare(b.nome, 'pt-BR');
  });
}

export function agruparPorStartup(esperando, subindo = [], startups = []) {
  if (!Array.isArray(startups) || !startups.length) return [];
  const mapa = new Map();
  for (const e of esperando) {
    const st = resolverStartup(e, startups) || STARTUP_OUTROS;
    if (!mapa.has(st.slug)) mapa.set(st.slug, { slug: st.slug, nome: st.nome, startup: st, entregas: [] });
    mapa.get(st.slug).entregas.push(e);
  }
  return ordenarBucketsPorStartup(mapa, startups).map((b) => {
    const projetos = agruparPorProjeto(b.entregas, subindo);
    return {
      slug: b.slug,
      nome: b.nome,
      startup: b.startup,
      total: b.entregas.length,
      emCurso: projetos.some((p) => p.emCurso),
      projetos,
    };
  });
}

export function agruparPorStartupNoAr(noAr, startups = []) {
  if (!Array.isArray(startups) || !startups.length) return [];
  const mapa = new Map();
  for (const e of noAr) {
    const st = resolverStartup(e, startups) || STARTUP_OUTROS;
    if (!mapa.has(st.slug)) mapa.set(st.slug, { slug: st.slug, nome: st.nome, startup: st, entregas: [] });
    mapa.get(st.slug).entregas.push(e);
  }
  const ordem = new Map(startups.map((s, i) => [s.slug, i]));
  const buckets = [...mapa.values()].map((b) => {
    const entregas = [...b.entregas].sort((a, c) => Number(c.fim_em || c.atualizado_em || 0) - Number(a.fim_em || a.atualizado_em || 0));
    const topo = entregas[0];
    const recente = topo ? Number(topo.fim_em || topo.atualizado_em || 0) : 0;
    return { ...b, entregas, total: entregas.length, recente };
  });
  return buckets.sort((a, b) => {
    if (b.recente !== a.recente) return b.recente - a.recente;
    if (a.slug === '_outros') return 1;
    if (b.slug === '_outros') return -1;
    const ia = ordem.has(a.slug) ? ordem.get(a.slug) : Number.MAX_SAFE_INTEGER;
    const ib = ordem.has(b.slug) ? ordem.get(b.slug) : Number.MAX_SAFE_INTEGER;
    return ia - ib;
  });
}

export function agruparLotesPorStartup(lotes, startups = []) {
  if (!Array.isArray(startups) || !startups.length) return [];
  const mapa = new Map();
  for (const l of lotes) {
    const primeira = Array.isArray(l && l.entregas) && l.entregas.length ? l.entregas[0] : null;
    const st = (primeira && resolverStartup(primeira, startups)) || STARTUP_OUTROS;
    if (!mapa.has(st.slug)) mapa.set(st.slug, { slug: st.slug, nome: st.nome, startup: st, lotes: [] });
    mapa.get(st.slug).lotes.push(l);
  }
  return ordenarBucketsPorStartup(mapa, startups);
}

export function barraFiltroStartups(startups, contagensPorSlug, totalGeral, selecionada, aoEscolher) {
  if (!Array.isArray(startups) || !startups.length) return null;
  garantirCss('subir');
  const contagem = (slug) => (contagensPorSlug && typeof contagensPorSlug.get === 'function' ? (contagensPorSlug.get(slug) || 0) : 0);
  const criarChip = (slug, rotulo, qtd) => {
    const ativo = selecionada === slug;
    const bt = h('button.n3b-startup-chip', {
      type: 'button',
      'data-filtro-startup': slug,
      'aria-pressed': ativo ? 'true' : 'false',
    }, T(rotulo), qtd > 0 ? [' ', h('span.n3b-seg-n', String(qtd))] : null);
    bt.addEventListener('click', () => aoEscolher(slug));
    return bt;
  };
  const chips = [criarChip('', 'Todas', totalGeral)];
  for (const s of startups) chips.push(criarChip(s.slug, s.nome, contagem(s.slug)));
  const nOutros = contagem('_outros');
  if (nOutros > 0 || selecionada === '_outros') chips.push(criarChip('_outros', STARTUP_OUTROS.nome, nOutros));
  return h('div.n3b-startup-barra', { role: 'group', 'aria-label': 'Filtrar por startup' }, ...chips);
}

export function cabecalhoStartup(g) {
  garantirCss('subir');
  return h('div.n3b-sec-cab.n3b-startup-cab',
    h('h2', T(g.nome)),
    h('span.n3b-seg-n', String(g.total)),
    g.emCurso ? h('span.selo.vez', 'subida em curso') : null);
}

/** Índice da etapa ativa (0..4) pelo que a entrega traz (`etapa`) ou pelo estado. */
export function etapaAtiva(e) {
  const et = txt(ler(e, 'etapa', 'passo')).toLowerCase();
  const i = ETAPAS_SUBIDA.findIndex(([id]) => id === et);
  if (i >= 0) return i;
  const st = txt(e.estado);
  if (st === 'aprovada') return 0;
  if (st === 'subindo') return e.mandada_em ? 2 : 1;
  if (st === 'no_ar') return ETAPAS_SUBIDA.length;
  return 0;
}

export function verificacoes(e) {
  const out = [];
  const testes = txt(e.testes);
  if (testes) out.push(['testes', `Testes: ${testes}`, /falh|erro|vermelh/i.test(testes) ? 'erro' : 'ok']);
  const rev = txt(e.revisao_estado);
  if (rev) out.push(['revisao', `Revisão por outro modelo: ${rev.replace(/_/g, ' ')}`, /aprov|ok/.test(rev) ? 'ok' : /reprov|bloq|ajuste/.test(rev) ? 'erro' : 'vez']);
  const risco = txt(e.risco);
  if (risco) out.push(['risco', `Risco ${risco}`, risco === 'baixo' ? 'ok' : risco === 'alto' ? 'erro' : 'vez']);
  const orc = txt(ler(e, 'orcamento_banco', 'orcamento'));
  if (orc) out.push(['orcamento', `Orçamento de consultas: ${orc}`, /ok|passou/.test(orc) ? 'ok' : 'vez']);
  if (txt(e.migracao)) out.push(['migracao', `Migração: ${txt(e.migracao)}`, 'vez']);
  return out;
}

// ---------- Esperando ----------

/**
 * Faixa do topo de Esperando: o modo em vigor sempre à vista, com o atalho pra Como sobe.
 * Lendo de novo (Atualizar), mostra o último modo lido; sem política lida, não afirma modo nenhum.
 */
export function faixaPolitica(u, aoConfigurar = () => irPara('subir', 'como-sobe')) {
  const sit = u && u.polSit;
  const p = u && u.politica && (sit === 'ok' || sit === 'carregando') ? lerPolitica(u.politica) : null;
  if (!p && sit !== 'erro' && sit !== 'faltando') return null;
  const modo = p ? p.modo : 'desconhecida';
  const ligada = ehLigada(modo);
  let frase;
  if (!p) frase = 'Não deu pra ler a política de subida: a tela não sabe se a subida automática está ligada.';
  else if (modo === 'desligada') frase = `${rotuloModo(modo)}: toda entrega abaixo espera o teu clique.`;
  else if (!ligada) frase = `${rotuloModo(modo)}: confira em Como sobe.`;
  else {
    frase = `${rotuloModo(modo)}: a entrega pronta sobe sozinha uns minutos depois de declarada${modo === 'com_migracao' ? ', inclusive com migration.' : '; com migration, ela espera aqui o teu clique.'}`;
    if (!p.semJanela) frase += ' Só anda com o CorpPane aberto numa tela.';
  }
  return h(`div.n3b-faixa.n3b-pol-faixa${ligada ? '.vez' : ''}`, { 'data-politica': modo, role: 'note' },
    icone(ligada ? 'subir' : 'config'),
    h('span', frase),
    h('div.acoes', botao('Configurar', { classe: 'pequeno fantasma', 'data-acao': 'configurar-subida-auto' }, aoConfigurar)));
}

/** Enfeita o cartão de entrega pronta (autor, título que abre a conversa, verificações, ações). */
export function enriquecerEntrega(vs, e, art, { esperando = false, emCurso = false, compacto = false } = {}) {
  garantirCss('subir');
  art.classList.add('n3b-entrega');
  const cab = art.querySelector('.orq-card-cab');
  const autor = txt(ler(e, 'autor', 'funcionario_slug', 'agente')).replace(/^@/, '');
  const mudaTxt = txt(e.muda);
  const titRotulo = (esperando && mudaTxt) ? mudaTxt : (compacto ? projetoDe(e) : (mudaTxt || projetoDe(e)));
  if (cab) {
    if (autor) noInicio(cab, avatarDe(autor, 'livre', 'pp'));
    const tit = cab.querySelector('strong');
    if (tit && e.conversa_id) {
      const b = h('button.n3b-tarefa-tit', { type: 'button', 'data-abrir-sessao': resolverIdSessao(e.conversa_id) || txt(e.conversa_id) }, T(titRotulo));
      b.addEventListener('click', () => abrirConversa(e.conversa_id, b));
      tit.replaceWith(b);
    }
  }
  const meta = art.querySelector('.orq-card-meta');
  if (meta) {
    if (compacto && esperando && mudaTxt) noInicio(meta, h('span.n3b-entrega-proj', T(projetoDe(e))));
    noInicio(meta, h('span.mono', `#${txt(e.id)}`));
    if (autor) meta.append(h('span.mono', `@${autor}`));
    const arq = num(ler(e, 'arquivos', 'n_arquivos'), NaN);
    if (Number.isFinite(arq)) meta.append(h('span', `${arq} arq.`));
    const mais = num(ler(e, 'linhas_mais', 'adicionadas'), NaN);
    const menos = num(ler(e, 'linhas_menos', 'removidas'), NaN);
    if (Number.isFinite(mais) || Number.isFinite(menos)) {
      meta.append(h('span.n3b-delta', h('span.ok', `+${Number.isFinite(mais) ? mais : 0}`), '/', h('span.erro', `−${Number.isFinite(menos) ? menos : 0}`)));
    }
  }
  const ver = verificacoes(e);
  if (ver.length) {
    art.append(h('ul.n3b-verif', { 'aria-label': 'Verificações' }, ver.map(([id, rot, fam]) => {
      const curto = fam === 'ok' && id !== 'migracao' ? rot.replace(/^Revisão por outro modelo:/, 'Revisão:').replace(/^Orçamento de consultas:/, 'Orçamento:') : rot;
      return h(`li.n3b-verif-pill.${fam}`, { 'data-verif': id, title: rot }, h(`span.n3b-led.${fam}`), curto);
    })));
  }
  if (emCurso && esperando) art.append(h('p.n3b-nota-seg', icone('cadeado'), ' Já há uma subida em curso neste projeto: esta espera a vez.'));
  if (esperando && podeEscrever()) {
    let acoes = art.querySelector('.acoes');
    if (!acoes) { acoes = h('div.acoes'); art.append(acoes); }
    acoes.append(...[
      e.conversa_id ? botao('Ver mudanças', { classe: 'fantasma pequeno' }, () => abrirConversa(e.conversa_id)) : null,
      podeDecidir('subir_aprovar') ? botao('Retirar', { classe: 'perigo pequeno', 'data-acao': 'retirar-entrega' }, () => retirar(vs, e)) : null,
      menuMais('Mais ações da entrega', [
        ['Solicitar nova revisão', () => pedidoNaCaixa(`Revisar de novo a entrega #${txt(e.id)} (${projetoDe(e)} · ${txt(e.branch)} · ${txt(e.sha).slice(0, 10)}).`)],
        ['Agendar promoção', () => pedidoNaCaixa(`Agendar a subida da entrega #${txt(e.id)} (${projetoDe(e)}) para `)],
        e.sha ? ['Copiar commit', () => copiar(txt(e.sha), 'Commit copiado.')] : null,
      ]),
    ].filter(Boolean));
  }
  return art;
}

async function retirar(vs, e) {
  const motivo = campoArea({ rows: '3', maxlength: '1000', 'aria-label': 'Motivo (opcional)' });
  const bt = botao('Retirar', { classe: 'perigo' });
  bt.addEventListener('click', acaoIdem(bt, async (k) => {
    await mandar('POST', `/api/orq/subidas/entregas/${enc(e.id)}/retirar`, motivo.value.trim() ? { motivo: motivo.value.trim() } : {}, k);
    dlg.close();
    return true;
  }, { ok: 'Entrega retirada. O ramo continua lá.', depois: () => vs.recarregar() }));
  const dlg = abrirDialogo({
    titulo: `Retirar a entrega #${txt(e.id)}?`,
    rotulo: 'Retirar entrega',
    corpo: [h('div.n3b-dlg-corpo',
      h('p', 'A entrega sai da fila de subida. O ramo não é apagado; o motivo vai pra conversa de origem.'),
      rotulado('Motivo', motivo, 'Opcional.'))],
    rodape: [botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()), bt],
  });
}

/** Bloco "Sem entrega declarada" (v1, faltando): conversas que pediram subida sem ramo/commit. */
export function blocoSemDeclaracao(vs, { startups = [], startupFiltro = '' } = {}) {
  garantirCss('subir');
  const u = vs.n3b || (vs.n3b = {});
  if (!u.semSit) {
    if (!logado() || !visivel(vs)) return null;
    u.semSit = 'carregando';
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;
    const vale = () => vs.n3b === u && aindaValido(ger, area);
    pegar('/api/v1/subir/sem-declaracao')
      .then(({ dados }) => { if (vale()) { u.sem = listaDe(dados, 'itens', 'conversas'); u.semSit = 'ok'; } })
      .catch((e) => { if (vale()) { u.sem = []; u.semSit = ehFaltando(e) ? 'faltando' : 'erro'; } })
      .finally(() => { if (vale() && vs.subvista === 'esperando') vs.render(); });
    return null;
  }
  const todos = u.sem || [];
  const temStartups = Array.isArray(startups) && startups.length > 0;
  const itens = (temStartups && startupFiltro)
    ? todos.filter((c) => (resolverStartup(c, startups) || STARTUP_OUTROS).slug === startupFiltro)
    : todos;
  if (!itens.length) return null;
  return h('section.n3b-sec.n3b-sem-decl', { 'aria-label': 'Sem entrega declarada' },
    h('div.n3b-sec-cab', h('h2', `Sem entrega declarada (${itens.length})`)),
    h('p.apoio', 'Pedir a declaração não sobe nada: só pede à conversa o ramo e o commit.'),
    h('div.lista', itens.map((c) => {
      const id = ler(c, 'conversa_id', 'id');
      const st = temStartups ? (resolverStartup(c, startups) || STARTUP_OUTROS) : null;
      const bPedir = podeEscrever() ? botao('Solicitar declaração', { classe: 'pequeno' }) : null;
      const bDisp = podeEscrever() ? botao('Dispensar', { classe: 'fantasma pequeno' }) : null;
      const rec = () => { u.semSit = ''; vs.render(); };
      if (bPedir) bPedir.addEventListener('click', acaoIdem(bPedir, (k) => mandar('POST', `/api/v1/subir/sem-declaracao/${enc(id)}/pedir`, {}, k), { ok: 'Pedido mandado à conversa.', depois: rec }));
      if (bDisp) bDisp.addEventListener('click', acaoIdem(bDisp, (k) => mandar('DELETE', `/api/v1/subir/sem-declaracao/${enc(id)}`, {}, k), { ok: 'Dispensado.', depois: rec }));
      return h('article.cartao.n3b-cartao', { 'data-sem-declaracao': txt(id) },
        h('div.n3b-cartao-cab',
          h('strong', T(ler(c, 'titulo', 'projeto'), `conversa #${txt(id)}`)),
          st && !startupFiltro ? h('span.selo.n3b-startup-selo', T(st.nome)) : null,
          linkConversa(id)),
        c.pedido ? h('p.n3b-trecho', T(c.pedido)) : null,
        h('div.acoes', bPedir, bDisp));
    })));
}

export function cabecalhoProjeto(g) {
  garantirCss('subir');
  return h('div.n3b-sec-cab.n3b-proj-cab',
    h('h2', T(g.projeto)),
    h('span.n3b-seg-n', String(g.entregas.length)),
    g.emCurso ? h('span.selo.vez', 'subida em curso') : null);
}

// ---------- Subindo ----------

export function etapasDe(e) {
  const at = etapaAtiva(e);
  const pct = num(ler(e, 'etapa_pct', 'progresso'), NaN);
  const ativaObj = ETAPAS_SUBIDA[Math.min(Math.max(at, 0), ETAPAS_SUBIDA.length - 1)];
  return h('div.n3b-stepper',
    h('ol.n3b-etapas.n3b-etapas-horiz', { 'aria-label': 'Etapas da subida' }, ETAPAS_SUBIDA.map(([id, rot], i) => {
      const est = i < at ? 'feita' : i === at ? 'ativa' : 'falta';
      return h(`li.n3b-etapa.${est}`, { 'data-etapa': id, 'aria-current': est === 'ativa' ? 'step' : undefined, title: rot },
        h(`span.n3b-led.${est === 'feita' ? 'ok' : est === 'ativa' ? 'vez' : ''}`),
        est === 'ativa' ? h('span.n3b-etapa-rot', rot) : h('span.so-leitor', rot),
        est === 'ativa' ? barra(Number.isFinite(pct) ? pct : 50, 100, `${rot} em andamento`) : null);
    })),
    ativaObj && at < ETAPAS_SUBIDA.length
      ? h('span.apoio.n3b-stepper-resumo', `Etapa ${at + 1}/${ETAPAS_SUBIDA.length}: ${ativaObj[1]}`)
      : null,
  );
}

export function enriquecerLote(vs, l, art) {
  garantirCss('subir');
  for (const e of l.entregas.filter((x) => txt(x.estado) === 'subindo')) {
    art.append(h('div.n3b-subida', { 'data-subida': txt(e.id) },
      h('strong', T(`${projetoDe(e)} · ${txt(e.sha).slice(0, 10)}`)),
      etapasDe(e),
      h('div.acoes',
        e.conversa_id ? botao('Abrir conversa de promoção', { classe: 'fantasma pequeno' }, () => abrirConversa(e.conversa_id)) : null,
        podeEscrever() && podeDecidir('subir_aprovar') ? botao('Interromper subida', { classe: 'perigo pequeno', 'data-acao': 'interromper' }, () => interromper(vs, e)) : null)));
  }
  return art;
}

async function interromper(vs, e) {
  const ok = await confirmar({
    titulo: `Interromper a subida de ${projetoDe(e)}?`,
    texto: 'Antes do deploy, a entrega volta pra fila. Depois do deploy, o caminho seguro é reverter a versão (em No ar).',
    rotuloOk: 'Interromper',
    perigo: true,
  });
  if (!ok) return;
  try {
    await mandar('POST', `/api/v1/subir/entregas/${enc(e.id)}/interromper`, {});
    avisar('Pedido de interrupção feito.');
    await vs.recarregar();
  } catch (err) {
    avisar(ehFaltando(err) ? 'Interromper ainda não está ligado neste servidor.' : err.message, true);
  }
}

/** Fiscal contra a mediana do projeto (quando o diagnóstico traz os números). */
export function fiscalMediana(f) {
  const dec = num(ler(f, 'decorrido_s', 'duracao_s'), NaN);
  const med = num(ler(f, 'mediana_s', 'mediana_projeto_s'), NaN);
  if (!Number.isFinite(dec) || !Number.isFinite(med) || med <= 0) return null;
  const razao = dec / med;
  const fam = razao >= 2 ? 'critico' : razao >= 1.3 ? 'atencao' : 'ok';
  return h('div.n3b-fiscal-med',
    h('span', `${Math.round(dec / 60)} min de ${Math.round(med / 60)} min (mediana do projeto)`),
    barra(Math.min(dec, med * 2), med * 2, 'Duração contra a mediana', fam),
    fam !== 'ok' ? h(`p.n3b-faixa.${fam === 'critico' ? 'erro' : 'vez'}`, fam === 'critico' ? 'Atrasada: mais que o dobro da mediana.' : 'Mais lenta que o normal.') : null);
}

// ---------- No ar ----------

const LAT = [['10m', '+10 min'], ['75m', '+75 min'], ['24h', '+24 h']];

export function itemNoArCompacto(vs, e) {
  garantirCss('subir');
  const sha10 = txt(e.sha).slice(0, 10);
  const qd = quando(e.fim_em || e.atualizado_em || e.criado_em);
  const lat = e.latencia && typeof e.latencia === 'object' ? e.latencia : null;
  const est = txt(e.estado, 'no_ar');
  const dots = lat
    ? h('ul.n3b-lat.n3b-lat-compacto', { 'aria-label': 'Conferência de latência' }, LAT.map(([k, rot]) => {
      const v = txt(lat[k] ?? lat[`l${k}`]);
      const fam = /aprov|ok|passou/.test(v) ? 'ok' : /reprov|falh/.test(v) ? 'erro' : 'vez';
      return h('li', { title: `${rot}: ${v || 'pendente'}` }, h(`span.n3b-led.${v ? fam : ''}`), h('span.n3b-lat-rot', rot));
    }))
    : null;
  const btCopiarSha = sha10
    ? botao(sha10, { classe: 'fantasma pequeno mono n3b-sha-bt', title: 'Copiar commit' }, (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      copiar(txt(e.sha), 'Commit copiado.');
    })
    : null;
  return h('details.cartao.n3b-noar-item', { 'data-entrega': String(e.id || ''), 'data-estado': est, 'data-detalhe-chave': `noar-${txt(e.id)}` },
    h('summary.n3b-noar-sum',
      h('strong', T(projetoDe(e))),
      btCopiarSha,
      qd ? h('span.apoio', qd) : null,
      est === 'retirada' ? seloEstado('retirada') : null,
      dots,
    ),
    h('div.n3b-noar-corpo',
      e.muda ? h('p.orq-card-texto', T(e.muda)) : null,
      e.resultado ? h('p.apoio', T(e.resultado)) : null,
      est === 'no_ar' && podeEscrever()
        ? h('div.acoes',
          botao('Ver medição de latência', { classe: 'fantasma pequeno' }, () => pedidoNaCaixa(`Como está a latência do deploy de ${projetoDe(e)} (${sha10})?`)),
          podeDecidir('subir_aprovar') ? botao('Reverter versão', { classe: 'perigo pequeno', 'data-acao': 'reverter' }, () => reverter(vs, e)) : null,
        )
        : null,
    ),
  );
}

export function enriquecerNoAr(vs, e, art) {
  garantirCss('subir');
  const lat = e.latencia && typeof e.latencia === 'object' ? e.latencia : null;
  if (lat) {
    art.append(h('ul.n3b-lat', { 'aria-label': 'Conferência de latência' }, LAT.map(([k, rot]) => {
      const v = txt(lat[k] ?? lat[`l${k}`]);
      const fam = /aprov|ok|passou/.test(v) ? 'ok' : /reprov|falh/.test(v) ? 'erro' : 'vez';
      return h('li', h(`span.n3b-led.${v ? fam : ''}`), `${rot}: ${v || 'pendente'}`);
    })));
  }
  if (txt(e.estado) === 'no_ar' && podeEscrever()) {
    let acoes = art.querySelector('.acoes');
    if (!acoes) { acoes = h('div.acoes'); art.append(acoes); }
    acoes.append(...[
      botao('Ver medição de latência', { classe: 'fantasma pequeno' }, () => pedidoNaCaixa(`Como está a latência do deploy de ${projetoDe(e)} (${txt(e.sha).slice(0, 10)})?`)),
      podeDecidir('subir_aprovar') ? botao('Reverter versão', { classe: 'perigo pequeno', 'data-acao': 'reverter' }, () => reverter(vs, e)) : null,
    ].filter(Boolean));
  }
  return art;
}

async function reverter(vs, e) {
  const ok = await confirmar({
    titulo: `Reverter ${projetoDe(e)} para a versão anterior?`,
    texto: `Sai do ar o commit ${txt(e.sha).slice(0, 10)}. Isso afeta produção.`,
    rotuloOk: 'Reverter versão',
    perigo: true,
  });
  if (!ok) return;
  try {
    await mandar('POST', `/api/v1/subir/entregas/${enc(e.id)}/reverter`, {});
    avisar('Reversão pedida.');
    await vs.recarregar();
  } catch (err) {
    avisar(ehFaltando(err) ? 'Reverter ainda não está ligado neste servidor.' : err.message, true);
  }
}

// ---------- Como sobe ----------

/** Selo do modo no cabeçalho de "Subida automática". */
function seloModo(modo) {
  const ligada = ehLigada(modo);
  const conhecido = ligada || modo === 'desligada';
  const rot = modo === 'desligada' ? 'Desligada' : ligada ? `Ligada · ${modo === 'com_migracao' ? 'com migration' : 'sem migration'}` : 'Modo desconhecido';
  return h(`span.selo${ligada ? '.vez' : ''}`, { 'data-politica-selo': conhecido ? modo : 'desconhecido' }, rot);
}

/** Interruptor (role=switch) que liga e desliga a subida automática; o estado vai no aria-checked. */
function interruptor(ligada, desabilitado, aoClicar) {
  const b = h('button.n3b-interruptor', {
    type: 'button', role: 'switch', 'aria-checked': ligada ? 'true' : 'false', 'aria-label': 'Subida automática',
    'data-acao': 'subida-auto', 'data-foco': 'auto', disabled: desabilitado,
  }, h('span.n3b-interruptor-trilho', { 'aria-hidden': 'true' }), h('span', { 'aria-hidden': 'true' }, ligada ? 'Ligada' : 'Desligada'));
  if (!desabilitado) b.addEventListener('click', aoClicar);
  return b;
}

/** `subida_auto_em`: o que já esperava antes de ligar não sobe sozinho (fluxo.rs, motivo "antes"). */
function notaDesde(p) {
  const desde = p.subidaAutoEm ? dataHoraCurta(p.subidaAutoEm) : '';
  return h('p.n3b-nota-seg', { 'data-politica-desde': desde ? 'sim' : 'nao' }, icone('relogio'),
    h('span', desde
      ? `Ligada desde ${desde}: só sobe sozinha a entrega declarada ou atualizada depois disso. As que já esperavam continuam pedindo o teu clique.`
      : 'Só sobe sozinha a entrega declarada ou atualizada depois de ligar. As que já esperavam continuam pedindo o teu clique.'));
}

/** Confirmação reforçada: o botão só vale depois de marcar o "entendi". Resolve true/false. */
export function confirmarReforcado({ titulo, textos, ciente, rotuloOk }) {
  return new Promise((resolver) => {
    let ok = false;
    const caixa = h('input', { type: 'checkbox', 'data-ciente': '' });
    const bt = botao(rotuloOk, { classe: 'perigo', 'data-confirmar': '', disabled: true }, () => {
      if (!caixa.checked) return;
      ok = true;
      dlg.close();
    });
    caixa.addEventListener('change', () => { bt.disabled = !caixa.checked; });
    const dlg = abrirDialogo({
      titulo,
      rotulo: titulo,
      corpo: [h('div.n3b-dlg-corpo', ...textos.map((t) => h('p', t)), h('label.n3b-check.n3b-ciente', caixa, h('span', ciente)))],
      rodape: [botao('Cancelar', { classe: 'fantasma' }, () => dlg.close()), bt],
      aoFechar: () => resolver(ok),
    });
  });
}

function confirmarComMigracao(p) {
  return confirmarReforcado({
    titulo: 'Subir também as migrations sem clique?',
    textos: [
      'Neste modo, a entrega com migration também sobe sozinha, uns minutos depois de declarada: a mudança no banco de produção é aplicada sem o teu clique.',
      p.revisao === 'nunca'
        ? 'A revisão por outro modelo está em "Nunca": nenhuma migration passa por outro modelo antes de subir.'
        : 'A revisão por outro modelo segue valendo: a entrega com migration só sobe depois do parecer.',
    ],
    ciente: 'Entendi que as migrations passam a subir sem o meu clique.',
    rotuloOk: 'Ligar com migration',
  });
}

/** Devolve o foco ao controle equivalente depois de redesenhar (num grupo, à opção marcada). True se focou. */
function focarDeNovo(corpo, chave) {
  const alvo = corpo.querySelector(`[data-foco="${chave}"]`);
  const el = alvo && alvo.getAttribute('role') === 'radiogroup'
    ? alvo.querySelector('[aria-checked="true"]') || alvo.querySelector('button')
    : alvo;
  if (!el || el.disabled || typeof el.focus !== 'function') return false;
  el.focus();
  return true;
}

export function renderComoSobe(vs, corpo, { startups = [], startupFiltro = '' } = {}) {
  garantirCss('subir');
  const blocoStartups = () => {
    const lista = Array.isArray(startups) ? startups : [];
    const vis = startupFiltro ? lista.filter((s) => s.slug === startupFiltro) : lista;
    if (!vis.length) return null;
    return h('section.cartao.n3b-cartao.n3b-startups-politica', { 'aria-label': 'Regras por startup' },
      h('div.n3b-sec-cab',
        h('h2', 'Por startup'),
        botao('Ver em Equipe', { classe: 'fantasma pequeno', 'data-acao': 'subir-ir-equipe' }, () => irPara('equipe', 'funcionarios'))),
      h('ul.n3b-startups-politica-lista', vis.map((s) => h('li', { 'data-startup-politica': s.slug },
        h('div.n3b-startup-pol-cab',
          h('strong', T(s.nome)),
          h(`span.selo${s.subida_auto ? '.ok' : ''}`, s.subida_auto ? 'automática' : 'manual')),
        (s.repos && s.repos.length) || s.regras
          ? h('details.n3b-det-leve',
            h('summary', `Repos e regras${s.repos && s.repos.length ? ` (${s.repos.length})` : ''}`),
            s.repos && s.repos.length
              ? h('div.n3b-startup-repos', s.repos.map((r) => h('span.mono', T(r))))
              : null,
            s.regras ? h('p.apoio', T(s.regras)) : null)
          : null))));
  };
  const invariantes = () => h('section.cartao.n3b-cartao.n3b-invariantes', { 'aria-label': 'Regras fixas' },
    h('h2', 'Sempre vale'),
    h('ul',
      h('li', 'Uma subida por projeto por vez.'),
      h('li', 'Sobe só da principal, com árvore limpa.'),
      h('li', 'Latência conferida sozinha em +10 min, +75 min e +24 h; reprovou, a volta segue um fluxo controlado.')));
  // Redesenha pela vista, que sabe a sub-vista na tela, o filtro e as startups de agora (em Esperando muda a
  // faixa; em Como sobe, o corpo, sempre o mesmo nó). Sem a vista (o bloco desenhado sozinho), o corpo.
  const redesenhar = () => {
    if (!visivel(vs)) return;
    if (typeof vs.render === 'function') vs.render();
    else if (vs.subvista === 'como-sobe') montar();
  };
  const recarregar = () => {
    const u = vs.n3b || (vs.n3b = {});
    u.politica = null;
    u.polSit = '';
    garantirPolitica(vs, redesenhar);
    redesenhar();
  };
  // Depois de um aviso de mudança: relê por trás, com a última política na tela (sem piscar nem perder o foco).
  const revalidar = () => {
    invalidarPolitica(vs);
    garantirPolitica(vs, redesenhar);
    redesenhar();
  };
  const montar = () => {
    const u = vs.n3b || (vs.n3b = {});
    // Sem a política lida, a tela não afirma modo nenhum (nem "Desligada") e não oferece mudar.
    if (u.polSit === 'erro' || u.polSit === 'faltando') {
      const msgPol = 'A política de subida ainda não está ligada neste servidor: a tela não sabe o modo em vigor e não muda nada daqui.';
      const btIaPol = botaoPedirIa(
        () => pedidoLigarRecurso({ titulo: 'Política de subida', detalhe: msgPol }),
        { classe: 'pequeno', origem: 'subir-politica-desligada', rotuloAria: 'Pedir pra IA ligar a política de subida' },
      );
      limpar(corpo,
        u.polSit === 'erro'
          ? blocoErroN3b(u.polErro, recarregar, 'ler a política de subida')
          : h('div.n3b-faixa', { 'data-politica-sit': 'faltando' },
            h('span', msgPol),
            btIaPol ? h('div.acoes', btIaPol) : null,
          ),
        blocoStartups(),
        invariantes());
      return;
    }
    // Relendo depois de um aviso de mudança, segue a última política lida; "Carregando…" só na primeira
    // leitura ou na que recomeça do zero (depois de um 409, por exemplo).
    if (u.polSit !== 'ok' && !(u.polSit === 'carregando' && u.politica)) {
      limpar(corpo, h('p.apoio', 'Carregando a política…'), blocoStartups(), invariantes());
      return;
    }
    const p = lerPolitica(u.politica);
    const pode = podeEditarPolitica(p);
    const ligada = ehLigada(p.modo);
    const conhecido = ligada || p.modo === 'desligada';
    // Enquanto um PUT voa, nada mais sai (o segundo clique levaria o etag velho e daria 409).
    const travar = (el) => {
      if (u.salvando) for (const b of [el, ...el.querySelectorAll('button')]) b.disabled = true;
      return el;
    };
    // W-95 / PS-C2: pessoa, área e desenho valem do clique até o PUT sair. O contexto é tomado antes de abrir
    // qualquer diálogo e conferido de novo logo antes do PUT: se mudou com o diálogo aberto (sair, 401, troca
    // de área), cancela sem ir à rede. `aindaValido` já exige pessoa logada.
    const contexto = () => ({ ger: estado.geracaoArea, area: estado.areaAtiva });
    const vivo = (c) => vs.n3b === u && aindaValido(c.ger, c.area);
    const salvar = async (mud, msgOk, c = contexto()) => {
      if (u.salvando || !vivo(c)) return;
      u.salvando = true;
      corpo.setAttribute('aria-busy', 'true');
      let reler = false;
      try {
        const { dados } = await mandar('PUT', '/api/v1/subir/politica', p.etag ? { ...mud, etag_base: p.etag } : { ...mud });
        if (!vivo(c)) return;
        avisar(msgOk);
        // Sem a política na resposta, o etag novo só vem relendo.
        if (temPolitica(dados)) u.politica = dados;
        else reler = true;
      } catch (e) {
        if (!vivo(c)) return;
        if (e instanceof ErroApi && e.status === 409) {
          avisar('A política mudou em outro lugar antes de salvar. Recarreguei a versão atual: confira e mude de novo.', true);
          reler = true;
        } else {
          avisar(ehFaltando(e) ? 'Salvar a política ainda não está ligado neste servidor.' : mensagemAmigavel(e), true);
        }
      } finally {
        if (vs.n3b === u) u.salvando = false;
        corpo.removeAttribute('aria-busy');
      }
      // Aviso de mudança chegou com o PUT voando (o desta tela ou o de outra aba): relê por trás.
      const velha = u.polVelha;
      u.polVelha = false;
      if (reler) recarregar();
      else if (velha) revalidar();
      else redesenhar();
    };
    const desligar = () => salvar({ modo_automatico: 'desligada' }, 'Subida automática desligada.');
    const alternar = async () => {
      if (ligada) { await desligar(); return; }
      const c = contexto();
      if (!vivo(c)) return;
      const ok = await confirmar({
        titulo: 'Ligar a subida automática?',
        texto: 'A entrega pronta passa a subir sozinha uns minutos depois de declarada, sem o teu clique. Liga sem migration: a entrega com migration continua esperando o teu clique. Só vale para o que for declarado ou atualizado depois de ligar.',
        rotuloOk: 'Ligar sem migration',
      });
      if (ok) await salvar({ modo_automatico: 'sem_migracao' }, `${rotuloModo('sem_migracao')}.`, c);
    };
    const escolherModo = async (m) => {
      if (m === p.modo) return;
      const c = contexto();
      if (!vivo(c)) return;
      if (m === 'com_migracao' && !(await confirmarComMigracao(p))) {
        if (vivo(c)) redesenhar();
        return;
      }
      await salvar({ modo_automatico: m }, `${rotuloModo(m)}.`, c);
    };
    // PUT só quando o valor muda; campo que o servidor trava fica à vista, desabilitado e sem ouvinte.
    const chave = (rot, campo, valor, editavel, ajuda) => {
      const c = h('input', { type: 'checkbox', 'data-politica': campo, 'data-foco': campo });
      c.checked = valor;
      c.disabled = !editavel || !!u.salvando;
      if (editavel) c.addEventListener('change', () => { if (c.checked !== valor) salvar({ [campo]: c.checked }, 'Política salva.'); });
      return h('label.n3b-check.n3b-pol-check', c, h('span', rot, ajuda ? h('span.apoio', ` — ${ajuda}`) : null));
    };

    let modoEl = null;
    if (ligada && pode) {
      modoEl = segmentado('O que sobe sozinho', MODOS_AUTO.filter(([k]) => k !== 'desligada'), p.modo, escolherModo);
      modoEl.setAttribute('data-foco', 'modo');
      modoEl.classList.add('n3b-pol-seg');
      travar(modoEl);
    } else if (ligada) {
      modoEl = h('p', 'Modo: ', h('strong', rotuloDe(MODOS_AUTO, p.modo)));
    }
    const auto = h('section.cartao.n3b-cartao.n3b-pol-auto', { 'aria-label': 'Subida automática', 'data-politica-modo': conhecido ? p.modo : 'desconhecido' },
      h('div.n3b-cartao-cab', h('h2', 'Subida automática'), seloModo(p.modo)),
      h('p.apoio', 'Nasce desligada: toda entrega espera o teu clique em Esperando. Ligada, a entrega pronta sobe sozinha uns minutos depois de declarada.'),
      conhecido
        ? travar(interruptor(ligada, !pode, alternar))
        : h('div.n3b-faixa.vez', { 'data-politica-sit': 'desconhecido' },
          h('span', 'O servidor devolveu um modo que a tela não conhece (', T(p.modo), '). Desligue para voltar a um modo conhecido.'),
          pode ? h('div.acoes', travar(botao('Desligar', { classe: 'pequeno', 'data-acao': 'subida-auto-desligar', 'data-foco': 'auto' }, desligar))) : null),
      modoEl,
      ligada ? h('p.apoio', p.modo === 'com_migracao' ? 'Migrations também sobem sem o teu clique.' : 'A entrega com migration espera o teu clique.') : null,
      ligada ? notaDesde(p) : null,
      ligada ? chave('Subir também sem janela aberta', 'sem_janela', p.semJanela, pode, 'o servidor sobe mesmo com o CorpPane fechado; desligado, só anda com o CorpPane aberto numa tela') : null,
      pode ? null : h('p.apoio', { 'data-politica-so-leitura': '' }, 'Só leitura: esta conta não muda a política de subida.'));

    const revConhecida = REVISAO_CRUZADA.some(([k]) => k === p.revisao);
    let revEl;
    if (pode) {
      revEl = segmentado('Quando revisar', REVISAO_CRUZADA, p.revisao, (m) => { if (m !== p.revisao) salvar({ revisao_cruzada: m }, 'Revisão salva.'); });
      revEl.setAttribute('data-foco', 'revisao');
      revEl.classList.add('n3b-pol-seg');
      travar(revEl);
    } else {
      revEl = h('p', h('strong', revConhecida ? rotuloDe(REVISAO_CRUZADA, p.revisao) : T(p.revisao)));
    }
    const revisao = h('section.cartao.n3b-cartao', { 'aria-label': 'Revisão cruzada' },
      h('h2', 'Revisão por outro modelo'),
      h('p.apoio', 'A entrega coberta passa por outro modelo ao ser declarada, e a subida automática espera o parecer.'),
      revEl,
      revConhecida ? null : h('p.apoio', 'O servidor devolveu um valor que a tela não conhece (', T(p.revisao), ').'));

    const execucao = h('section.cartao.n3b-cartao', { 'aria-label': 'Execução e fiscal' },
      h('h2', 'Execução e fiscalização'),
      chave('Agente de release separado da conversa autora', 'agente_release', p.agenteRelease, pode && p.agenteReleaseEditavel,
        p.agenteReleaseEditavel ? '' : 'definido pelo servidor'),
      chave('Fiscal de subidas', 'fiscal', p.fiscal, pode && p.fiscalEditavel,
        `acompanha a duração contra a mediana e avisa atraso ou trava${p.fiscalEditavel ? '' : ' (definido pelo servidor)'}`));

    const ativo = typeof document !== 'undefined' ? document.activeElement : null;
    const antes = ativo && typeof ativo.closest === 'function' && corpo.contains(ativo) ? ativo.closest('[data-foco]') : null;
    // Redesenhado com um PUT voando (outro aviso do servidor no meio), o controle com foco volta travado e o foco
    // cai no <body>: fica anotado e volta a ele quando destravar, se a pessoa não foi pra outro lugar.
    const solto = !ativo || ativo === document.body;
    const chaveFoco = antes ? antes.getAttribute('data-foco') : solto ? u.focoPendente || '' : '';
    limpar(corpo, auto, revisao, execucao, blocoStartups(), invariantes());
    u.focoPendente = chaveFoco && !focarDeNovo(corpo, chaveFoco) && u.salvando ? chaveFoco : '';
  };
  garantirPolitica(vs, redesenhar);
  montar();
}

/** Entrega pelo id no estado do orquestrador (entregas na raiz ou em `subidas`). */
export function entregaPorId(orq, id) {
  const o = orq && typeof orq === 'object' ? orq : {};
  const lista = listaDe(o, 'entregas').concat(listaDe(o.subidas || {}, 'entregas'));
  return lista.find((e) => String(e && e.id) === String(id)) || null;
}

/** Mesmo commit: compara pelo menor prefixo comum (a tela pode ter só os 10 primeiros). */
export function mesmoCommit(a, b) {
  const x = txt(a).toLowerCase();
  const y = txt(b).toLowerCase();
  if (!x || !y) return x === y;
  const n = Math.min(x.length, y.length);
  return n >= 7 && x.slice(0, n) === y.slice(0, n);
}

export { garantirCss, dataHoraCurta, quando, seloEstado, podeDecidir };
