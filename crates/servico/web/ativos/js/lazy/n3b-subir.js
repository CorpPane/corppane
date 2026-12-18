// Subir N3-B (W-61): Esperando agrupado por projeto (uma subida por projeto), verificações,
// Retirar com motivo, "Sem entrega declarada"; Subindo com etapas em <progress> e fiscal contra a
// mediana; No ar com latência +10 min/+75 min/+24 h e Reverter; Como sobe (política, S-24).
// Chamado pela VistaSubir (orq-subir.js), que segue dona da carga e do aprovar/lote.
// Rotas que faltam no servidor ficam em ROTAS-FALTANDO-N3B.md (/api/v1/subir/*).

import { abrirDialogo, confirmar } from '../dialogos.js';
import { estado, podeEscrever, podeMudarEmpresa } from '../estado.js';
import {
  garantirCss, noInicio, antesDe, ler, listaDe, num, quando, dataHoraCurta, T, ehPessoa, pegar, mandar, enc, ehFaltando,
  acaoIdem, segmentado, rotulado, campoArea, menuMais, avatarDe, seloEstado, copiar, linkConversa,
  abrirConversa, irPara, pedidoNaCaixa, barra, h, botao, limpar, icone, txt, avisar, blocoErroN3b, podeDecidir,
} from './n3b-base.js';
import { botaoPedirIa, pedidoLigarRecurso } from './pedir-ia.js';

export const ETAPAS_SUBIDA = [
  ['integracao', 'Integração na principal'],
  ['preflight', 'Verificação prévia'],
  ['deploy', 'Deploy'],
  ['conferencia', 'Conferência em produção'],
  ['latencia', 'Latência +10 min'],
];

export const MODOS_AUTO = [
  ['desligada', 'Desligada (padrão)'],
  ['risco_baixo', 'Só risco baixo'],
  ['tudo_validado', 'Tudo que passou nas verificações'],
];
export const REVISAO_CRUZADA = [
  ['sempre', 'Sempre'],
  ['risco_medio_alto', 'Risco médio e alto'],
  ['nunca', 'Nunca'],
];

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

export function faixaPolitica(pol) {
  const modo = txt(pol && ler(pol, 'modo_automatico', 'modoAutomatico'), 'desligada');
  if (modo === 'desligada') return null;
  return h('div.n3b-faixa.vez', { 'data-politica': modo }, icone('porti'),
    h('span', `Subida automática ligada (${modo.replace(/_/g, ' ')}): as entregas abaixo ficaram retidas pra decisão humana.`),
    h('div.acoes', botao('Ver Como sobe', { classe: 'pequeno fantasma' }, () => irPara('subir', 'como-sobe'))));
}

/** Enfeita o cartão de entrega pronta (autor, título que abre a conversa, verificações, ações). */
export function enriquecerEntrega(vs, e, art, { esperando = false, emCurso = false } = {}) {
  garantirCss('subir');
  art.classList.add('n3b-entrega');
  const cab = art.querySelector('.orq-card-cab');
  const autor = txt(ler(e, 'autor', 'funcionario_slug', 'agente')).replace(/^@/, '');
  if (cab) {
    if (autor) noInicio(cab, avatarDe(autor, 'livre', 'pp'));
    const tit = cab.querySelector('strong');
    if (tit && e.conversa_id) {
      const b = h('button.n3b-tarefa-tit', { type: 'button', 'data-abrir-sessao': txt(e.conversa_id) }, T(projetoDe(e)));
      b.addEventListener('click', () => abrirConversa(e.conversa_id, b));
      tit.replaceWith(b);
    }
  }
  const meta = art.querySelector('.orq-card-meta');
  if (meta) {
    noInicio(meta, h('span.mono', `#${txt(e.id)}`));
    if (autor) meta.append(h('span.mono', `@${autor}`));
    const arq = num(ler(e, 'arquivos', 'n_arquivos'), NaN);
    if (Number.isFinite(arq)) meta.append(h('span', `${arq} arquivo${arq === 1 ? '' : 's'}`));
    const mais = num(ler(e, 'linhas_mais', 'adicionadas'), NaN);
    const menos = num(ler(e, 'linhas_menos', 'removidas'), NaN);
    if (Number.isFinite(mais) || Number.isFinite(menos)) {
      meta.append(h('span.n3b-delta', h('span.ok', `+${Number.isFinite(mais) ? mais : 0}`), ' / ', h('span.erro', `−${Number.isFinite(menos) ? menos : 0}`)));
    }
  }
  const ver = verificacoes(e);
  if (ver.length) {
    art.append(h('ul.n3b-verif', { 'aria-label': 'Verificações' }, ver.map(([id, rot, fam]) => h('li', { 'data-verif': id }, h(`span.n3b-led.${fam}`), rot))));
  }
  if (emCurso && esperando) art.append(h('p.n3b-nota-seg', icone('cadeado'), ' Já há uma subida em curso neste projeto: esta espera a vez.'));
  if (esperando && podeEscrever()) {
    let acoes = art.querySelector('.acoes');
    if (!acoes) { acoes = h('div.acoes'); art.append(acoes); }
    acoes.append(...[
      e.conversa_id ? botao('Ver mudanças', { classe: 'fantasma pequeno' }, () => abrirConversa(e.conversa_id)) : null,
      podeDecidir('subir_aprovar') ? botao('Retirar', { classe: 'perigo pequeno', 'data-acao': 'retirar-entrega' }, () => retirar(vs, e)) : null,
      menuMais('Mais ações da entrega', [
        e.conversa_id ? ['Abrir conversa', () => abrirConversa(e.conversa_id)] : null,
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
    u.semSit = 'carregando';
    pegar('/api/v1/subir/sem-declaracao')
      .then(({ dados }) => { u.sem = listaDe(dados, 'itens', 'conversas'); u.semSit = 'ok'; })
      .catch((e) => { u.sem = []; u.semSit = ehFaltando(e) ? 'faltando' : 'erro'; })
      .finally(() => { if (vs.subvista === 'esperando') vs.render(); });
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
  return h('ol.n3b-etapas', { 'aria-label': 'Etapas da subida' }, ETAPAS_SUBIDA.map(([id, rot], i) => {
    const est = i < at ? 'feita' : i === at ? 'ativa' : 'falta';
    return h(`li.n3b-etapa.${est}`, { 'data-etapa': id, 'aria-current': est === 'ativa' ? 'step' : undefined },
      h(`span.n3b-led.${est === 'feita' ? 'ok' : est === 'ativa' ? 'vez' : ''}`),
      h('span', rot),
      est === 'ativa' ? barra(Number.isFinite(pct) ? pct : 50, 100, `${rot} em andamento`) : null);
  }));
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

export function renderComoSobe(vs, corpo, { startups = [], startupFiltro = '' } = {}) {
  garantirCss('subir');
  const u = vs.n3b || (vs.n3b = {});
  const pode = podeMudarEmpresa() && ehPessoa();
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
        s.repos && s.repos.length
          ? h('div.n3b-startup-repos', s.repos.map((r) => h('span.mono', T(r))))
          : null,
        s.regras ? h('p.apoio', T(s.regras)) : null))));
  };
  const invariantes = () => h('section.cartao.n3b-cartao.n3b-invariantes', { 'aria-label': 'Regras fixas' },
    h('h2', 'Sempre vale'),
    h('ul',
      h('li', 'Uma subida por projeto por vez.'),
      h('li', 'Sobe só da principal, com árvore limpa.'),
      h('li', 'Latência conferida sozinha em +10 min, +75 min e +24 h; reprovou, a volta segue um fluxo controlado.')));
  const montar = () => {
    // Sem a política lida, a tela não afirma modo nenhum (nem "Desligada") e não oferece mudar.
    if (u.polSit === 'erro' || u.polSit === 'faltando') {
      const msgPol = 'A política de subida ainda não está ligada neste servidor: a tela não sabe o modo em vigor e não muda nada daqui.';
      const btIaPol = botaoPedirIa(
        () => pedidoLigarRecurso({ titulo: 'Política de subida', detalhe: msgPol }),
        { classe: 'pequeno', origem: 'subir-politica-desligada', rotuloAria: 'Pedir pra IA ligar a política de subida' },
      );
      limpar(corpo,
        u.polSit === 'erro'
          ? blocoErroN3b(u.polErro, () => { u.polSit = ''; renderComoSobe(vs, corpo, { startups, startupFiltro }); }, 'ler a política de subida')
          : h('div.n3b-faixa', { 'data-politica-sit': 'faltando' },
            h('span', msgPol),
            btIaPol ? h('div.acoes', btIaPol) : null,
          ),
        blocoStartups(),
        invariantes());
      return;
    }
    const p = u.politica || {};
    const etag = txt(ler(p, 'etag', 'versao'));
    const salvar = async (mud) => {
      try {
        const { dados } = await mandar('PUT', '/api/v1/subir/politica', { ...mud, etag_base: etag || undefined });
        u.politica = dados && typeof dados === 'object' ? dados : { ...p, ...mud };
        avisar('Política salva.');
      } catch (e) {
        avisar(ehFaltando(e) ? 'Salvar a política ainda não está ligado neste servidor.' : e.message, true);
      }
      montar();
    };
    const modo = txt(ler(p, 'modo_automatico'), 'desligada');
    const chave = (rot, campo, ajuda) => {
      const c = h('input', { type: 'checkbox', 'data-politica': campo });
      c.checked = p[campo] === true;
      c.disabled = !pode;
      c.addEventListener('change', () => salvar({ [campo]: c.checked }));
      return h('label.n3b-check', c, h('span', rot, ajuda ? h('span.apoio', ` — ${ajuda}`) : null));
    };
    limpar(corpo,
      h('section.cartao.n3b-cartao', { 'aria-label': 'Aprovação humana' },
        h('h2', 'Subida automática'),
        h('p.apoio', 'Nasce desligada. Ligar exige uma pessoa administradora.'),
        pode
          ? segmentado('Modo de subida automática', MODOS_AUTO, modo, async (m) => {
            if (m !== 'desligada' && !(await confirmar({ titulo: 'Ligar a subida automática?', texto: 'Entregas que passarem nas verificações vão subir sem o teu clique.', rotuloOk: 'Ligar' }))) { montar(); return; }
            salvar({ modo_automatico: m });
          })
          : h('p', h('strong', (MODOS_AUTO.find(([id]) => id === modo) || [, modo])[1])),
        modo !== 'desligada' ? chave('Subir também sem janela aberta', 'sem_janela') : null),
      h('section.cartao.n3b-cartao', { 'aria-label': 'Revisão cruzada' },
        h('h2', 'Revisão por outro modelo'),
        pode
          ? segmentado('Quando revisar', REVISAO_CRUZADA, txt(p.revisao_cruzada, 'sempre'), (m) => salvar({ revisao_cruzada: m }))
          : h('p', (REVISAO_CRUZADA.find(([id]) => id === txt(p.revisao_cruzada, 'sempre')) || [, '—'])[1])),
      h('section.cartao.n3b-cartao', { 'aria-label': 'Execução e fiscal' },
        h('h2', 'Execução e fiscalização'),
        chave('Agente de release separado da conversa autora', 'agente_release'),
        chave('Fiscal de subidas', 'fiscal', 'acompanha duração contra a mediana e avisa atraso ou trava')),
      blocoStartups(),
      invariantes(),
    );
  };
  if (!u.polSit) {
    u.polSit = 'carregando';
    limpar(corpo, h('p.apoio', 'Carregando a política…'));
    pegar('/api/v1/subir/politica')
      .then(({ dados }) => { u.politica = dados || {}; u.polSit = 'ok'; })
      .catch((e) => { u.politica = null; u.polErro = e; u.polSit = ehFaltando(e) ? 'faltando' : 'erro'; })
      .finally(() => { if (vs.subvista === 'como-sobe') montar(); });
    return;
  }
  if (u.polSit !== 'carregando') montar();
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
