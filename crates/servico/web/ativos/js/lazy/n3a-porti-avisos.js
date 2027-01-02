// Submódulo de Avisos, Markdown de dúvidas, Push e Preferências de Por ti (extraído de n3a-porti.js).
// Sem importações circulares. CSP C-8 / Trusted Types: só h() e textContent.

import { h, botao, limpar } from '../dom.js';
import { chamar, Intencao, ErroApi, mensagemAmigavel } from '../api.js';
import { abrirDialogo, avisar, confirmar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { estado, emitir } from '../estado.js';
import { resolverIdSessao } from './sessao-id.js';
import { txt, tempoRelativo, bytesUtf8, FMT_NUMERO } from '../util.js';
import { podeLer, comSinal } from './n3a-leituras.js';
import { renderizarMarkdown } from './markdown-doc.js';
import { vincularArquivosNaDuvida } from './n3a-conversa.js';
import { animarSaida } from './motion.js';

const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';
const revelado = (tag, texto) => { const el = h(tag); revelarEm(el, texto); return el; };
const mostrar = (el, m) => { el.hidden = !m; el.textContent = m || ''; };

let depsAvisos = { aoCarregar: () => {} };
export function configurarAvisosDeps(d) { depsAvisos = { ...depsAvisos, ...d }; }

export function estadoCarga(v, k, vazioTit, vazioTxt) {
  const st = v.n3a;
  const s = st.situacao[k];
  if (s === 'carregando' || s === 'nunca') {
    return h('div.esqueleto.n3a-porti-esq', { 'aria-busy': 'true', 'aria-label': 'Carregando', 'data-estado-n3a': 'carregando' }, h('div.esqueleto-item'), h('div.esqueleto-item'));
  }
  if (s === 'erro') {
    const e = st.erro[k];
    return h('div.bloco-erro', { role: 'alert', 'data-estado-n3a': 'erro' },
      h('strong', mensagemAmigavel(e)),
      h('span.codigo', e instanceof ErroApi ? `código: ${e.codigo}${e.status ? ` · HTTP ${e.status}` : ''}` : 'código: desconhecido'),
      h('div.acoes', botao('Tentar novamente', { classe: 'primario', 'data-acao': 'porti-repetir' }, () => depsAvisos.aoCarregar(v, true, { daPessoa: true }))));
  }
  if (s === 'ausente') return null;
  return vazioTit ? h('div.estado-vazio', { 'data-estado-n3a': 'vazio', 'data-vazio': `n3a-${k}` }, h('h2', vazioTit), h('p', vazioTxt)) : null;
}

/** Não lidos da pessoa segundo o servidor (contadores.nao_lidos_total); null quando não veio contador. */
export function totalNaoLidosServidor(st) {
  const c = st && st.avisosContadores;
  const bruto = c && typeof c === 'object' ? c.nao_lidos_total : undefined;
  if (bruto === null || bruto === undefined || bruto === '' || typeof bruto === 'boolean') return null;
  const n = Number(bruto);
  return Number.isFinite(n) ? Math.max(0, n) : null;
}

export function proximoSeqAvisos() { return ++seqAvisos; }

export const RECARGA_MS = 10000;
export const LIMITE_AVISOS = 50;
export const MAX_LIMITE_AVISOS = 200; // teto do servidor por pedido (c6_avisos.rs MAX_ITENS_POR_TI)
const HISTORICO_AVISOS = 200; // acima disso o servidor apaga os já lidos (repositorio.rs MAX_AVISOS_ATIVOS_POR_PESSOA)
export const DETALHE_AVISO_MAX_CURTO = 140;
export const FILTROS_AVISOS = Object.freeze([
  ['nao_lidos', 'Não lidos'],
  ['precisa_de_ti', 'Precisa de ti'],
  ['todos', 'Todos'],
  ['rotinas', 'Rotinas'],
  ['pessoas', 'Pessoas'],
]);
const SUBS = ['duvidas', 'avisos', 'envios'];
const SECOES_CONFIG_AVISO = new Set([
  'conta', 'pessoas', 'avisos', 'agentes', 'trabalho', 'filtros-revisao', 'ditado', 'empresa', 'instalacao',
  'rede', 'meu-uso-rede', 'atualizacoes', 'areas', 'aparencia', 'ajuda', 'sobre',
]);
const ESQUEMAS_PROIBIDOS_ROTA = ['javascript', 'data', 'vbscript', 'file'];

/** Converte timestamp de aviso (segundos Unix, ms Unix ou ISO) para tempo relativo sem NaN. */
export function formatarHoraAviso(valor, agora = Date.now()) {
  if (valor === null || valor === undefined || valor === '') return '';
  let ms = NaN;
  if (typeof valor === 'number') {
    if (!Number.isFinite(valor) || valor <= 0) return '';
    ms = valor < 1e11 ? valor * 1000 : valor;
  } else if (typeof valor === 'string') {
    const s = valor.trim();
    if (!s) return '';
    if (/^\d+(?:\.\d+)?$/.test(s)) {
      const n = Number(s);
      if (!Number.isFinite(n) || n <= 0) return '';
      ms = n < 1e11 ? n * 1000 : n;
    } else {
      ms = Date.parse(s);
    }
  }
  if (!Number.isFinite(ms)) return '';
  return tempoRelativo(new Date(ms).toISOString(), agora);
}

/** Normaliza gravidade do aviso para o conjunto fechado do C6 (`critico`, `atencao`, `info`). */
export function gravidadeAviso(a) {
  const g = txt(a && a.gravidade).trim().toLowerCase();
  if (g === 'critico' || g === 'atencao' || g === 'info') return g;
  const n = txt(a && a.nivel).trim().toLowerCase();
  if (n === 'critico' || n === 'erro') return 'critico';
  if (n === 'atencao' || n === 'alerta') return 'atencao';
  if (a && a.origem_tipo === 'seguranca') return 'critico';
  return 'info';
}

/** True para avisos `atencao`/`critico` (o filtro "Precisa de ti"). */
export function avisoPrecisaAtencao(a) {
  const g = gravidadeAviso(a);
  return g === 'critico' || g === 'atencao';
}

export const avisoNaoLido = (a) => !!a && !a.lido && !a.lido_em;

/** True se o detalhe passa de 3 linhas prováveis no cartão (140 chars ou > 3 quebras). */
export function detalheEhLongo(texto) {
  const s = txt(texto).trim();
  if (!s) return false;
  if (s.length > DETALHE_AVISO_MAX_CURTO) return true;
  return s.split(/\r\n|\r|\n/).length > 3;
}

/** Validação anti-open-redirect (espelho de validar_rota_destino C6-16.1 / W-92). */
export function rotaDestinoSegura(bruta) {
  if (typeof bruta !== 'string') return '';
  const r = bruta.trim();
  if (!r || r.length > 512 || !r.startsWith('/')) return '';
  if (r.includes('//') || r.includes('\\') || r.includes('..')) return '';
  if (/[\u0000-\u001f\u007f-\u009f\s]/.test(r)) return '';
  const low = r.toLowerCase();
  if (low.includes('://') || ESQUEMAS_PROIBIDOS_ROTA.some((e) => low.includes(`${e}:`))) return '';
  if (
    low.startsWith('/%2f') || low.startsWith('/%5c')
    || /%(?:5c|2e%2e|2f%2f|00|0a|0d)/.test(low)
    || low.includes('%2e.') || low.includes('.%2e')
  ) return '';
  try {
    const dec = decodeURIComponent(r);
    const decLow = dec.toLowerCase();
    if (
      decLow.includes('//') || decLow.includes('\\') || decLow.includes('..')
      || decLow.includes('://') || ESQUEMAS_PROIBIDOS_ROTA.some((e) => decLow.includes(`${e}:`))
      || /[\u0000-\u001f\u007f-\u009f\s]/.test(dec)
    ) return '';
  } catch {
    return '';
  }
  return r;
}

/** Mapeia um `conversa_id` numérico para o UUID real de sessão já conhecido na memória (nunca devolve o número cru). */
export function resolverSessaoPorConversaId(cid, sessoes = [...estado.sessoes.values()], orqEstado = estado.orqEstado) {
  return resolverIdSessao(cid, sessoes, orqEstado);
}

/**
 * Resolve o UUID real de sessão ligado a um aviso:
 * 1) `a.sessao` (preenchido pelo servidor em `/api/v1/por-ti/avisos`),
 * 2) `a.conversa_id` mapeado contra `estado.sessoes` / `estado.orqEstado.conversas`,
 * 3) fallback em `a.origem_id` (`concluida-<cid>`, `duvida-<id>`, `fiscal-acao-<id>`).
 * Nunca devolve `conversa_id` numérico sem UUID (evita 404 em `GET /api/v1/sessoes/<id>`).
 */
export function resolverSessaoDoAviso(
  a,
  sessoes = [...estado.sessoes.values()],
  orqEstado = estado.orqEstado,
  orqDuvidas = estado.orqDuvidas,
) {
  if (!a || typeof a !== 'object') return '';
  if (typeof a.sessao === 'string' && a.sessao.trim()) {
    const s = a.sessao.trim();
    return /^\d+$/.test(s) ? resolverSessaoPorConversaId(s, sessoes, orqEstado) : s;
  }
  const cidRaw = a.conversa_id ?? a.conversaId;
  if (cidRaw !== undefined && cidRaw !== null && String(cidRaw).trim() !== '') {
    const sid = resolverSessaoPorConversaId(cidRaw, sessoes, orqEstado);
    if (sid) return sid;
  }
  const orig = typeof a.origem_id === 'string' ? a.origem_id.trim() : '';
  if (!orig) return '';
  const mConv = /^concluida-(\d+)(?:-|$)/.exec(orig);
  if (mConv) {
    const sid = resolverSessaoPorConversaId(mConv[1], sessoes, orqEstado);
    if (sid) return sid;
  }
  const mDuv = /^(?:duvida|fiscal-acao)-(\d+)(?:-|$)/.exec(orig);
  if (mDuv && Array.isArray(orqDuvidas)) {
    const duv = orqDuvidas.find((d) => d && String(d.id) === mDuv[1]);
    if (duv) {
      if (typeof duv.sessao === 'string' && duv.sessao.trim() && !/^\d+$/.test(duv.sessao.trim())) {
        return duv.sessao.trim();
      }
      const dCid = duv.conversa_id ?? duv.conversaId;
      const sid = resolverSessaoPorConversaId(dCid, sessoes, orqEstado);
      if (sid) return sid;
    }
  }
  return '';
}

function destinoLegadoHash(hash, rota) {
  if (hash === 'duvidas') return { tipo: 'vista', vista: 'porti', subvista: 'duvidas', rotulo: 'Abrir Dúvidas', rota };
  if (hash === 'agendados') return { tipo: 'vista', vista: 'agenda', subvista: 'agendados', rotulo: 'Abrir Agendados', rota };
  if (hash === 'subir') return { tipo: 'vista', vista: 'subir', subvista: null, rotulo: 'Abrir Subir', rota };
  return null;
}

/** Resolve o destino de abertura de um aviso: prioriza `rota_destino` do C6 e mantém fallback `sessao`/`vista`. */
export function resolverDestinoAviso(a) {
  if (!a || typeof a !== 'object') return null;
  const rota = rotaDestinoSegura(a.rota_destino);
  const sessaoAviso = resolverSessaoDoAviso(a);
  if (rota) {
    const qIdx = rota.search(/[?#]/);
    const camBruto = qIdx >= 0 ? rota.slice(0, qIdx) : rota;
    const p = camBruto.replace(/\/+$/, '') || '/';
    const hIdx = rota.indexOf('#');
    const hash = hIdx >= 0 ? rota.slice(hIdx + 1).trim().toLowerCase() : '';
    if (p === '/conversas/nova') return { tipo: 'vista', vista: 'caixa', subvista: null, rotulo: 'Abrir Caixa', rota };
    const mSes = /^\/(?:conversas|sessoes)\/([A-Za-z0-9._:%-]{1,128})$/.exec(p);
    if (mSes) {
      let sid = mSes[1];
      try { sid = decodeURIComponent(sid); } catch { /* usa bruto validado */ }
      if (/^[A-Za-z0-9._:-]{1,128}$/.test(sid)) {
        if (/^\d+$/.test(sid)) {
          const resolvido = sessaoAviso || resolverSessaoPorConversaId(sid);
          if (resolvido) sid = resolvido;
        }
        return { tipo: 'sessao', sessao: sid, rotulo: 'Abrir conversa', rota };
      }
    }
    if (p === '/' && hash) {
      const legado = destinoLegadoHash(hash, rota);
      if (legado) {
        const orig = typeof a.origem_id === 'string' ? a.origem_id.trim() : '';
        const concluida = orig.startsWith('concluida-') || txt(a.titulo).startsWith('Concluído:');
        if (sessaoAviso) {
          return concluida
            ? { tipo: 'sessao', sessao: sessaoAviso, rotulo: 'Abrir chat', rota }
            : { tipo: 'sessao', sessao: sessaoAviso, rotulo: 'Abrir chat', rota, secundario: legado };
        }
        if (hash === 'duvidas' && concluida) {
          return { tipo: 'vista', vista: 'porti', subvista: 'entregaveis', rotulo: 'Ver entregável', rota };
        }
        return legado;
      }
    }
    if (p === '/' || p === '/caixa' || p === '/orq/caixa') return { tipo: 'vista', vista: 'caixa', subvista: null, rotulo: 'Abrir', rota };
    if (p === '/por-ti' || p === '/orq/por-ti') return { tipo: 'vista', vista: 'porti', subvista: null, rotulo: 'Abrir', rota };
    const mPorti = /^\/por-ti\/([a-z-]{2,20})$/.exec(p);
    if (mPorti) return { tipo: 'vista', vista: 'porti', subvista: mPorti[1], rotulo: mPorti[1] === 'entregaveis' ? 'Ver entregável' : 'Abrir', rota };
    if (p === '/subir' || p === '/orq/subir') return { tipo: 'vista', vista: 'subir', subvista: null, rotulo: 'Abrir', rota };
    if (p === '/conversas' || p === '/orq/conversas') return { tipo: 'vista', vista: 'conversas', subvista: null, rotulo: 'Abrir', rota };
    if (p === '/equipe' || p === '/orq/equipe') return { tipo: 'vista', vista: 'equipe', subvista: null, rotulo: 'Abrir', rota };
    if (p === '/agenda' || p === '/orq/agenda') return { tipo: 'vista', vista: 'agenda', subvista: null, rotulo: 'Abrir', rota };
    if (p === '/agenda/gatilhos' || p === '/orq/agenda/gatilhos') return { tipo: 'vista', vista: 'agenda', subvista: 'gatilhos', rotulo: 'Abrir', rota };
    const mAgSub = /^\/agenda\/(rotinas|scripts|tarefas|agendados|gatilhos)(?:\/[^/]+)?$/.exec(p);
    if (mAgSub) return { tipo: 'vista', vista: 'agenda', subvista: mAgSub[1], rotulo: 'Abrir', rota };
    if (p === '/rotinas' || p.startsWith('/rotinas/')) return { tipo: 'vista', vista: 'agenda', subvista: 'rotinas', rotulo: 'Abrir', rota };
    if (p === '/conhecimento' || p === '/orq/conhecimento') return { tipo: 'vista', vista: 'conhecimento', subvista: null, rotulo: 'Abrir', rota };
    if (p === '/ideias' || p === '/orq/ideias') return { tipo: 'vista', vista: 'ideias', subvista: null, rotulo: 'Abrir', rota };
    if (p === '/arquivos' || p === '/arquivos/pastas') return { tipo: 'vista', vista: 'arquivos', subvista: null, rotulo: 'Abrir', rota };
    if (p === '/navegador') return { tipo: 'vista', vista: 'navegador', subvista: null, rotulo: 'Abrir', rota };
    if (p === '/terminal') return { tipo: 'vista', vista: 'terminal', subvista: null, rotulo: 'Abrir', rota };
    if (p === '/apps') return { tipo: 'vista', vista: 'apps', subvista: 'apps', rotulo: 'Abrir', rota };
    // aviso de app (c6_avisos.rs): a rota é o lançador do próprio app, que abre em aba própria como em Apps
    const mApp = /^\/apps\/([A-Za-z0-9_-]{1,64})(?:\/abrir)?$/.exec(p);
    if (mApp) return { tipo: 'externo', url: `/apps/${mApp[1]}/abrir`, rotulo: 'Abrir app ↗', rota };
    if (p === '/publicados') return { tipo: 'vista', vista: 'apps', subvista: 'publicados', rotulo: 'Abrir', rota };
    if (p === '/habilidades') return { tipo: 'vista', vista: 'apps', subvista: 'habilidades', rotulo: 'Abrir', rota };
    if (p === '/conexoes' || p === '/conexoes/maquinas' || p === '/nos') return { tipo: 'vista', vista: 'conexoes', subvista: 'servidores', rotulo: 'Abrir', rota };
    if (p === '/conexoes/servidores/parear') return { tipo: 'vista', vista: 'conexoes', subvista: 'parear', rotulo: 'Abrir', rota };
    const mRede = /^\/conexoes\/maquinas\/([^/]+)\/rede$/.exec(p);
    if (mRede) return { tipo: 'vista', vista: 'conexoes', subvista: `rede:${mRede[1]}`, rotulo: 'Abrir', rota };
    if (p === '/config' || p === '/seguranca') return { tipo: 'vista', vista: 'config', subvista: 'conta', rotulo: 'Abrir', rota };
    const mCfg = /^\/config\/([a-z-]{1,20})$/.exec(p);
    if (mCfg && SECOES_CONFIG_AVISO.has(mCfg[1])) {
      if (mCfg[1] === 'agentes' && qIdx >= 0) {
        const mCli = /[?&]cli=(github|wrangler)(?:&|$)/.exec(rota.slice(qIdx));
        if (mCli) return { tipo: 'vista', vista: 'config', subvista: 'agentes', rotulo: 'Conectar', rota, cli: mCli[1] };
      }
      return { tipo: 'vista', vista: 'config', subvista: mCfg[1], rotulo: 'Abrir', rota };
    }
    const mN3b = /^\/(equipe|agenda|subir|arquivos|apps|conexoes|ideias)\/([a-z-]{2,20})$/.exec(p);
    if (mN3b) return { tipo: 'vista', vista: mN3b[1] === 'arquivos' ? 'conhecimento' : mN3b[1], subvista: mN3b[2], rotulo: 'Abrir', rota };
    return { tipo: 'rota', rota, rotulo: 'Abrir' };
  }
  if (sessaoAviso) {
    return { tipo: 'sessao', sessao: sessaoAviso, rotulo: 'Abrir conversa', rota: null };
  }
  if (typeof a.vista === 'string' && a.vista.trim()) {
    return { tipo: 'vista', vista: a.vista.trim(), subvista: a.subvista ? txt(a.subvista) : null, rotulo: 'Abrir', rota: null };
  }
  return null;
}

/**
 * Monta a URL de GET /api/v1/por-ti/avisos com filtro, cursor e limite.
 * Sem `area` de propósito: o sino e os contadores são da pessoa, e o servidor, quando recebe `area`,
 * tira da lista todo aviso sem área (segurança, sistema, agenda e app nascem com `area_id` nulo).
 */
export function urlAvisos({ filtro = 'nao_lidos', cursor = '', limite = LIMITE_AVISOS } = {}) {
  const f = FILTROS_AVISOS.some(([id]) => id === filtro) ? filtro : 'nao_lidos';
  const lim = Number.isInteger(limite) ? Math.max(1, Math.min(MAX_LIMITE_AVISOS, limite)) : LIMITE_AVISOS;
  const q = new URLSearchParams();
  q.set('filtro', f);
  if (cursor) q.set('cursor', String(cursor));
  q.set('limite', String(lim));
  return `/api/v1/por-ti/avisos?${q.toString()}`;
}

/** Filtra avisos em memória com a mesma semântica do SQL de c6_avisos.rs (mantém tela consistente entre recargas). */
export function filtrarAvisosLocal(avisos, filtro = 'nao_lidos') {
  const todos = (Array.isArray(avisos) ? avisos : []).filter(Boolean);
  switch (filtro) {
    case 'todos': return todos;
    case 'precisa_de_ti': return todos.filter((a) => !a.lido && !a.lido_em && avisoPrecisaAtencao(a));
    case 'pessoas': return todos.filter((a) => a.origem_tipo === 'pessoa');
    case 'rotinas': return todos.filter((a) => a.origem_tipo === 'rotina' || a.origem_tipo === 'script');
    case 'nao_lidos':
    default: return todos.filter((a) => !a.lido && !a.lido_em);
  }
}

/** True se `a` vem depois de `ref` na ordem da lista do servidor (`atualizado_em DESC, id DESC`). */
function depoisNaOrdemAvisos(a, ref) {
  const ta = Number(a && a.atualizado_em);
  const tr = Number(ref && ref.atualizado_em);
  if (!Number.isFinite(ta) || !Number.isFinite(tr)) return false;
  return ta < tr || (ta === tr && String(a.id) < String(ref.id));
}

/**
 * Recarga do topo da lista. Até MAX_LIMITE_AVISOS itens carregados a resposta já é a lista inteira;
 * acima disso o servidor só devolve os mais recentes, e a cauda que a pessoa já tinha carregado fica
 * (com o cursor dela), para a lista não encolher a cada recarga.
 */
export function fundirRecargaAvisos(antigos, frescos, cursorFresco, cursorAntigo) {
  const novos = (Array.isArray(frescos) ? frescos : []).filter(Boolean);
  const velhos = (Array.isArray(antigos) ? antigos : []).filter(Boolean);
  const cursor = typeof cursorFresco === 'string' && cursorFresco ? cursorFresco : null;
  if (velhos.length <= MAX_LIMITE_AVISOS || !cursor || !novos.length) return { avisos: novos, cursor };
  const ult = novos[novos.length - 1];
  const ids = new Set(novos.map((a) => String(a.id)));
  const cauda = velhos.filter((a) => !ids.has(String(a.id)) && depoisNaOrdemAvisos(a, ult));
  if (!cauda.length) return { avisos: novos, cursor };
  return { avisos: novos.concat(cauda), cursor: typeof cursorAntigo === 'string' && cursorAntigo ? cursorAntigo : null };
}

/**
 * "Ver mais" só fica à vista quando o detalhe de fato passa das 3 linhas na largura atual (em tela larga
 * cabe mais texto que no celular). Sem layout (fora da tela ou sem navegador) vale a conta de `detalheEhLongo`.
 */
export function ajustarVerMaisAvisos(raiz) {
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return 0;
  let medidos = 0;
  for (const det of raiz.querySelectorAll('.n3a-aviso-det.truncado')) {
    const bt = det.nextElementSibling;
    if (!bt || typeof bt.getAttribute !== 'function' || bt.getAttribute('data-acao') !== 'aviso-expandir') continue;
    const alt = Number(det.clientHeight) || 0;
    if (!alt) continue;
    bt.hidden = !(Number(det.scrollHeight) > alt + 1);
    medidos++;
  }
  return medidos;
}

let ajusteVerMaisMarcado = false;
export function agendarAjusteVerMais(v) {
  if (ajusteVerMaisMarcado || typeof requestAnimationFrame !== 'function') return;
  ajusteVerMaisMarcado = true;
  requestAnimationFrame(() => {
    ajusteVerMaisMarcado = false;
    if (v && v.subvista === 'avisos' && v.corpo) ajustarVerMaisAvisos(v.corpo);
  });
}

// sequência dos pedidos de avisos: do módulo, para não repetir número depois de novoEstado() (troca de área, sair)
let seqAvisos = 0;

const MAX_BYTES_DUV = 128 * 1024;
const RE_DUV_FENCE = /^ {0,3}(`{3,}|~{3,})[ \t]*([^`\s]*)[ \t]*$/;
const RE_DUV_BLOCO = /^ {0,3}(?:#{1,6}[ \t]+|>[ \t]?|[-*_](?:[ \t]*[-*_]){2,}[ \t]*$)/;
const RE_DUV_LISTA = /^[ \t]*(?:[-*+][ \t]+|\d{1,9}[.)][ \t]+)/;
const RE_DUV_SEP_TAB = /^[ \t]*(?:\|[ \t]*)?:?-{3,}:?(?:[ \t]*\|[ \t]*:?-{3,}:?)*(?:[ \t]*\|)?[ \t]*$/;
const RE_DUV_ANTES_NUM1 = /[:.?!;)`»"'*]$/;
const RE_DUV_ANTES_NUMK = /[.?!;)`»"'*]$/;
const RE_DUV_ANTES_BULLET = /[:.?!;]$/;
const RE_DUV_ANTES_BULLET_CONT = /[.?!;]$/;
const RE_DUV_ITEM_INICIO = /^[A-Za-zÀ-ÿ*`(["«]/;

const cortarInicio = (s) => s.replace(/^[ \t]+/, '');
const cortarFim = (s) => s.replace(/[ \t]+$/, '');
export const cortarPontas = (s) => cortarFim(cortarInicio(s));
const soEspacoAscii = (s) => /^[ \t]*$/.test(s);

/** Intervalos [ini, fim] de uma linha fora de trechos em crases inline (`...`). */
function spansForaCrase(s) {
  const out = [];
  let ini = 0;
  let i = 0;
  while (i < s.length) {
    if (s[i] === '`') {
      const fim = s.indexOf('`', i + 1);
      if (fim > i) {
        if (i > ini) out.push([ini, i]);
        i = fim + 1;
        ini = i;
        continue;
      }
    }
    i++;
  }
  if (ini < s.length) out.push([ini, s.length]);
  return out;
}

/**
 * Colapsa runs longos de espaços em linhas fora de blocos cercados (evita backtracking O(N²) em
 * markdown-doc.js em parágrafos, blockquotes e crases inline, mantendo U+FEFF intacto para M-73).
 */
function normalizarEspacosLinha(linha, preservarIndent) {
  let prefixo = '';
  let corpo = linha;
  if (preservarIndent) {
    const m = /^([ \t]+)/.exec(linha);
    if (m) {
      prefixo = m[1].slice(0, 32);
      corpo = linha.slice(m[1].length);
    }
  } else {
    corpo = cortarInicio(linha);
  }
  if (!corpo.includes('   ')) return prefixo + corpo;
  const hard = corpo.endsWith('  ');
  const colapsado = corpo.replace(/ {3,}/g, ' ');
  return prefixo + (hard && !colapsado.endsWith('  ') ? `${colapsado.replace(/ $/, '')}  ` : colapsado);
}

/** Quebra bullets inline (`- **...**`) colados após pontuação forte numa mesma linha (sem fatiar travessão solto). */
function expandirBulletsInline(linha) {
  if (!linha || linha.length < 12) return [linha];
  if (/^ {0,3}(?:#{1,6}[ \t]+|>[ \t]?|\|)/.test(linha)) return [linha];
  const jaLista = /^ {0,3}[-*+][ \t]+/.test(linha);
  const cortes = [];
  for (const [ini, fim] of spansForaCrase(linha)) {
    let p = ini;
    while (p < fim) {
      const idx = linha.indexOf('- **', p);
      if (idx < 0 || idx + 4 > fim) break;
      if (idx > 0 && /[ \t]/.test(linha[idx - 1])) {
        let prev = idx - 1;
        while (prev >= 0 && /[ \t]/.test(linha[prev])) prev--;
        if (prev >= 0) {
          const re = jaLista || cortes.length > 0 ? RE_DUV_ANTES_BULLET_CONT : RE_DUV_ANTES_BULLET;
          if (re.test(linha[prev])) cortes.push({ corte: prev + 1, item: idx });
        }
      }
      p = idx + 4;
    }
  }
  if (!cortes.length || (!jaLista && cortes.length < 2)) return [linha];
  const out = [];
  const pref = cortarFim(linha.slice(0, cortes[0].corte));
  if (pref) {
    out.push(pref);
    if (!jaLista) out.push('');
  }
  for (let k = 0; k < cortes.length; k++) {
    const start = cortes[k].item;
    const end = k + 1 < cortes.length ? cortes[k + 1].corte : linha.length;
    const item = cortarPontas(linha.slice(start, end));
    if (item) out.push(item);
  }
  return out;
}

/** Quebra listas numeradas inline (`1. ... 2. ...` ou `1) ... 2) ...`) em O(M) sem afetar prosa ou métricas com `:`. */
function expandirNumeradosInline(linha) {
  if (!linha || linha.length < 12) return [linha];
  if (/^ {0,3}(?:#{1,6}[ \t]+|>[ \t]?|\|)/.test(linha)) return [linha];
  const marcs = [];
  for (const [ini, fim] of spansForaCrase(linha)) {
    for (let i = ini; i < fim; i++) {
      const ch = linha[i];
      if (ch < '1' || ch > '9') continue;
      if (i > 0 && !/[ \t]/.test(linha[i - 1])) continue;
      let j = i + 1;
      if (j < fim && linha[j] >= '0' && linha[j] <= '9') j++;
      if (j + 1 >= fim) continue;
      const sep = linha[j];
      if (sep !== '.' && sep !== ')') continue;
      if (!/[ \t]/.test(linha[j + 1])) continue;
      let k = j + 1;
      while (k < linha.length && /[ \t]/.test(linha[k])) k++;
      if (k >= linha.length) continue;
      const resto = linha.slice(k, Math.min(linha.length, k + 2));
      if (!RE_DUV_ITEM_INICIO.test(resto)) continue;
      const num = Number(linha.slice(i, j));
      let corte = i;
      let antesChar = '';
      if (i > 0) {
        let prev = i - 1;
        while (prev >= 0 && /[ \t]/.test(linha[prev])) prev--;
        if (prev < 0) {
          corte = 0;
        } else {
          antesChar = linha[prev];
          corte = prev + 1;
        }
      }
      const podeIniciar = !antesChar || RE_DUV_ANTES_NUM1.test(antesChar);
      const podeContinuar = Boolean(antesChar) && RE_DUV_ANTES_NUMK.test(antesChar);
      if ((num === 1 && podeIniciar) || (num >= 2 && podeContinuar)) {
        marcs.push({ corte, item: i, num, sep });
      }
      i = j;
    }
  }
  if (marcs.length < 2) return [linha];
  let melhor = null;
  const sepTentado = new Set();
  for (let a = 0; a < marcs.length; a++) {
    if (marcs[a].num !== 1 || sepTentado.has(marcs[a].sep)) continue;
    sepTentado.add(marcs[a].sep);
    const cadeia = [marcs[a]];
    let prox = 2;
    for (let b = a + 1; b < marcs.length && prox <= 12; b++) {
      if (marcs[b].sep === marcs[a].sep && marcs[b].num === prox) {
        cadeia.push(marcs[b]);
        prox++;
      }
    }
    if (cadeia.length >= 2) {
      melhor = cadeia;
      break;
    }
  }
  if (!melhor) return [linha];
  const out = [];
  const pref = cortarFim(linha.slice(0, melhor[0].corte));
  if (pref) {
    out.push(pref);
    out.push('');
  }
  for (let k = 0; k < melhor.length; k++) {
    const start = melhor[k].item;
    const end = k + 1 < melhor.length ? melhor[k + 1].corte : linha.length;
    const item = cortarPontas(linha.slice(start, end));
    if (item) out.push(item);
  }
  return out;
}

/**
 * Normaliza o texto de uma dúvida para Markdown legível (preservando quebras de linha,
 * expandindo listas `1. ... 2. ...` e `- **...**` coladas numa linha e respeitando blocos cercados e crases).
 */
export function prepararMarkdownDuvida(bruto) {
  const entradas = String(bruto ?? '').replace(/\r\n?/g, '\n').split('\n');
  const expandidas = [];
  let cerca = null;
  for (const linha of entradas) {
    if (cerca) {
      expandidas.push(linha);
      const t = cortarPontas(linha);
      if (t.startsWith(cerca[0].repeat(cerca.length)) && t.replace(/[`~]/g, '') === '') cerca = null;
      continue;
    }
    const mf = RE_DUV_FENCE.exec(linha);
    if (mf) {
      cerca = mf[1];
      expandidas.push(linha);
      continue;
    }
    for (const sub of expandirNumeradosInline(linha)) {
      for (const s2 of expandirBulletsInline(sub)) expandidas.push(s2);
    }
  }
  // Preserva quebras de linha simples (\n) em parágrafos comuns como hard break (`  \n`) em O(N)
  const saida = [];
  cerca = null;
  let emTabela = false;
  for (let i = 0; i < expandidas.length; i++) {
    const l = expandidas[i];
    if (cerca) {
      saida.push(l);
      const t = cortarPontas(l);
      if (t.startsWith(cerca[0].repeat(cerca.length)) && t.replace(/[`~]/g, '') === '') cerca = null;
      continue;
    }
    const mf = RE_DUV_FENCE.exec(l);
    if (mf) {
      emTabela = false;
      cerca = mf[1];
      saida.push(l);
      continue;
    }
    const prox = i + 1 < expandidas.length ? expandidas[i + 1] : '';
    if (soEspacoAscii(l)) {
      emTabela = false;
      saida.push(l);
      continue;
    }
    if (emTabela) {
      if (l.includes('|')) {
        saida.push(l);
        continue;
      }
      emTabela = false;
    }
    const ehBloco = RE_DUV_BLOCO.test(l) || RE_DUV_LISTA.test(l);
    if (!ehBloco && l.includes('|') && i + 1 < expandidas.length && RE_DUV_SEP_TAB.test(prox)) {
      emTabela = true;
      saida.push(l);
      continue;
    }
    const limpa = normalizarEspacosLinha(l, ehBloco);
    const linhaPar = !ehBloco;
    const proxBloco = RE_DUV_FENCE.test(prox) || RE_DUV_BLOCO.test(prox) || RE_DUV_LISTA.test(prox);
    const proxTabela = !proxBloco && prox.includes('|') && i + 2 < expandidas.length && RE_DUV_SEP_TAB.test(expandidas[i + 2]);
    const proxPar = !soEspacoAscii(prox) && !proxBloco && !proxTabela;
    if (linhaPar && proxPar && !limpa.endsWith('  ') && !limpa.endsWith('\\')) saida.push(`${limpa}  `);
    else saida.push(limpa);
  }
  // Evita que um separador `---` (mesmo com U+FEFF) na linha 1 vire frontmatter YAML colapsado em markdown-doc.js
  if (saida.length && saida[0].trim() === '---') saida[0] = saida[0].replace('---', '***');
  return saida.join('\n');
}

function renderizarFallbackLongo(alvo, bruto) {
  const p = h('p');
  revelarEm(p, bruto.slice(0, 16000));
  alvo.replaceChildren(p, h('p.apoio', 'Texto da dúvida resumido por exceder o limite de exibição.'));
  alvo.setAttribute('data-md-duvida', '1');
  return alvo;
}

/**
 * Renderiza o corpo de uma dúvida com o parser Markdown seguro do portal (CSP + Trusted Types + M-73),
 * convertendo arquivos e imagens citados em chips clicáveis / prévias abrindo no leitor integrado.
 */
export function renderizarTextoDuvida(alvo, texto, ctx = {}) {
  if (!alvo) return alvo;
  const bruto = String(texto ?? '');
  if (bytesUtf8(bruto) > MAX_BYTES_DUV) return renderizarFallbackLongo(alvo, bruto);
  const preparado = prepararMarkdownDuvida(bruto);
  if (bytesUtf8(preparado) > MAX_BYTES_DUV) return renderizarFallbackLongo(alvo, bruto);
  const res = renderizarMarkdown(preparado, { maxBytes: MAX_BYTES_DUV, maxNos: 2000, maxProf: 16 });
  // Converte links internos de arquivo resolvíveis em chips clicáveis (o resto vira texto/code sem <a> morto)
  vincularArquivosNaDuvida(res.el, ctx);
  for (const a of [...res.el.querySelectorAll('a.md-link-interno')]) {
    const cam = a.getAttribute('data-caminho-rel');
    if (cam) {
      const sp = h('span.duv-ref-arq');
      const rotulo = (a.textContent || '').trim();
      const cod = h('code');
      revelarEm(cod, cam);
      if (rotulo && rotulo !== cam) {
        for (const f of [...a.childNodes]) sp.append(f);
        sp.append(document.createTextNode(' ('), cod, document.createTextNode(')'));
      } else {
        sp.append(cod);
      }
      a.replaceWith(sp);
    } else {
      const href = a.getAttribute('href') || '';
      const slug = href.startsWith('#') ? href.slice(1) : '';
      const temAlvo = slug && res.titulos.some((t) => t.id === slug || t.id.endsWith(`-${slug}`));
      if (!temAlvo) {
        const sp = h('span');
        for (const f of [...a.childNodes]) sp.append(f);
        a.replaceWith(sp);
      }
    }
  }
  alvo.replaceChildren(...[...res.el.childNodes]);
  alvo.setAttribute('data-md-duvida', '1');
  return alvo;
}

/**
 * Contadores da resposta da lista. O servidor soma e subtrai o contador a cada mudança, e ele pode guardar sobra
 * antiga (6 a mais em 25/12/2026): o sino ficava aceso com a lista vazia. Com "Não lidos" inteira em mãos (sem
 * página seguinte), quem conta é a lista.
 */
export function contadoresDaLista(dados, filtro, lista) {
  const c = dados && dados.contadores;
  if (!c || typeof c !== 'object') return null;
  if (filtro !== 'nao_lidos' || dados.proximo_cursor) return c;
  const contar = (fn) => lista.filter((a) => avisoNaoLido(a) && fn(a)).length;
  return {
    ...c,
    nao_lidos_total: contar(() => true),
    nao_lidos_rotinas: contar((a) => a.origem_tipo === 'rotina' || a.origem_tipo === 'script'),
    nao_lidos_criticos: contar((a) => a.gravidade === 'critico'),
  };
}

export function normalizarListaAvisos(dados) {
  const lista = Array.isArray(dados && dados.itens)
    ? dados.itens
    : Array.isArray(dados && dados.avisos)
      ? dados.avisos
      : [];
  for (const a of lista) {
    if (a && (a.lido_em !== null && a.lido_em !== undefined && a.lido_em !== '' && a.lido_em !== 0)) a.lido = true;
  }
  return lista;
}

/**
 * Busca a página 1 (troca de filtro) ou a página seguinte (`mais: true`) de avisos com `filtro`, `cursor` e
 * `limite`. A marca da página seguinte tem dono: só o pedido que a ligou a desliga, então troca de filtro
 * ou recarga no meio não deixam o botão preso em "Carregando…".
 */
export async function carregarAvisos(v, { mais = false, limite = LIMITE_AVISOS } = {}) {
  const st = v && v.n3a;
  if (!st) return false;
  if (mais && (!st.avisosCursor || st.avisosMaisSeq)) return false;
  const ger = estado.geracaoArea;
  const filtroPedido = st.filtroAvisos;
  const seq = ++seqAvisos;
  st.avisosSeq = seq;
  st.avisosMaisSeq = mais ? seq : 0;
  if (!mais) {
    st.avisosCursor = null;
    st.avisosRecargaPendente = false;
    if (st.situacao.avisos !== 'ausente') st.situacao.avisos = 'carregando';
  }
  v.render();
  const url = urlAvisos({ filtro: filtroPedido, cursor: mais ? st.avisosCursor : '', limite });
  try {
    const { dados } = await chamar(url);
    if (ger !== estado.geracaoArea || st.avisosSeq !== seq) return false;
    const novos = normalizarListaAvisos(dados);
    if (mais) {
      const vistos = new Set(st.dados.avisos.map((x) => (x && x.id !== undefined && x.id !== null ? String(x.id) : '')));
      for (const a of novos) {
        const chave = a && a.id !== undefined && a.id !== null ? String(a.id) : '';
        if (chave && vistos.has(chave)) continue;
        if (chave) vistos.add(chave);
        st.dados.avisos.push(a);
      }
    } else {
      st.dados.avisos = novos;
    }
    st.avisosCursor = typeof dados.proximo_cursor === 'string' && dados.proximo_cursor ? dados.proximo_cursor : null;
    if (!mais) st.avisosFiltroLista = filtroPedido;
    st.avisosContadores = contadoresDaLista(dados, mais ? '' : filtroPedido, novos) || st.avisosContadores;
    st.situacao.avisos = 'ok';
    return true;
  } catch (e) {
    if (ger !== estado.geracaoArea || st.avisosSeq !== seq) return false;
    if (mais) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`, true);
    } else if (e instanceof ErroApi && (e.status === 404 || e.status === 501)) {
      st.situacao.avisos = 'ausente';
    } else if (!(e instanceof ErroApi && e.status === 401)) {
      st.situacao.avisos = 'erro';
      st.erro.avisos = e;
    }
    return false;
  } finally {
    const eraMais = st.avisosMaisSeq === seq;
    if (eraMais) st.avisosMaisSeq = 0;
    if (st.avisosSeq === seq) v.render();
    // recarga que chegou com a página seguinte em voo esperou a vez: roda agora
    if (eraMais && st.avisosRecargaPendente) {
      st.avisosRecargaPendente = false;
      depsAvisos.aoCarregar(v, true);
    }
  }
}
// ---------------------------------------------------------------------------
// Avisos
// ---------------------------------------------------------------------------
function rotuloFiltroAviso(st, id, rotBase, todos) {
  const c = st.avisosContadores;
  if (id === 'nao_lidos') {
    const total = totalNaoLidosServidor(st);
    const n = total === null ? todos.filter((a) => !a.lido && !a.lido_em).length : total;
    return `${rotBase} (${n})`;
  }
  if (id === 'rotinas' && c && Number.isFinite(Number(c.nao_lidos_rotinas)) && Number(c.nao_lidos_rotinas) > 0) {
    return `${rotBase} (${Number(c.nao_lidos_rotinas)})`;
  }
  if (id === 'precisa_de_ti') {
    const nLocal = todos.filter((a) => !a.lido && !a.lido_em && avisoPrecisaAtencao(a)).length;
    const nCrit = c && Number.isFinite(Number(c.nao_lidos_criticos)) ? Number(c.nao_lidos_criticos) : 0;
    const n = Math.max(nLocal, nCrit);
    return n > 0 ? `${rotBase} (${n})` : rotBase;
  }
  if (id === 'todos' && st.filtroAvisos === 'todos' && st.situacao.avisos === 'ok') {
    return st.avisosCursor ? `${rotBase} (${todos.length}+)` : `${rotBase} (${todos.length})`;
  }
  return rotBase;
}

/** Só apps ou aparelho de leitura: a rota de lote recusa (403) e a marcação vai um a um, por /leituras. */
function marcaUmAUm() {
  const eu = estado.eu || {};
  return eu.escopo_acesso === 'so_apps' || eu.escopo_aparelho === 'leitura';
}

/**
 * O que "Marcar todos como lidos" vai marcar: tudo o que a pessoa não leu, pelo contador do servidor, ou só a lista
 * carregada para quem marca um a um (e num servidor sem contador).
 */
export function resumoNaoLidos(st) {
  const lista = st.dados.avisos.filter(avisoNaoLido);
  const criticos = lista.filter((a) => gravidadeAviso(a) === 'critico').length;
  const temAtencao = lista.some((a) => gravidadeAviso(a) === 'atencao');
  const servidor = marcaUmAUm() ? null : totalNaoLidosServidor(st);
  if (servidor === null || servidor <= lista.length) return { total: lista.length, criticos, atencao: temAtencao };
  // parte ainda não carregada: os críticos o servidor conta; os de atenção podem existir
  return { total: servidor, criticos: Math.max(criticos, Number(st.avisosContadores.nao_lidos_criticos) || 0), atencao: true };
}

/** Pergunta do "Marcar todos como lidos": quantos, o que entra junto e o que não volta atrás. */
export function textoMarcarTodos({ total, criticos, atencao }, filtro = 'nao_lidos') {
  const inclui = [
    criticos ? `${FMT_NUMERO.format(criticos)} ${criticos === 1 ? 'crítico' : 'críticos'}` : '',
    atencao ? 'os de atenção' : '',
  ].filter(Boolean).join(' e ');
  return {
    titulo: total === 1 ? 'Marcar 1 aviso como lido?' : `Marcar ${FMT_NUMERO.format(total)} avisos como lidos?`,
    texto: [
      inclui && `Inclui ${inclui}.`,
      filtro !== 'nao_lidos' && filtro !== 'todos' && 'Vale para todos os avisos, não só os deste filtro.',
      total > HISTORICO_AVISOS ? `Não dá para desfazer, e só ${HISTORICO_AVISOS} ficam no histórico.` : 'Não dá para desfazer.',
    ].filter(Boolean).join(' '),
  };
}

/** Um clique e uma confirmação zeram os não lidos, crítico e atenção inclusive (#102844). */
async function marcarTodosLidos(v) {
  const st = v.n3a;
  let visto;
  do {
    visto = resumoNaoLidos(st);
    if (!visto.total || !(await confirmar({ ...textoMarcarTodos(visto, st.filtroAvisos), rotuloOk: 'Marcar como lidos' }))) return;
    // chegou aviso com a pergunta aberta: pergunta de novo, para nenhum novo ser marcado sem a pessoa saber
  } while (resumoNaoLidos(st).total > visto.total);
  st.avisosMarcando = true;
  v.render();
  await marcarLidos(v, st.dados.avisos.filter(avisoNaoLido).map((a) => a.id), { todos: true });
  st.avisosMarcando = false;
  v.render();
}

export function secaoAvisos(v) {
  const st = v.n3a;
  const todos = st.dados.avisos.filter(Boolean);
  const lista = filtrarAvisosLocal(todos, st.filtroAvisos);
  const filtro = h('div.n3a-filtro', { role: 'radiogroup', 'aria-label': 'Filtro de avisos' },
    FILTROS_AVISOS.map(([id, rot]) => {
      const b = botao(rotuloFiltroAviso(st, id, rot, todos), { classe: 'pequeno', role: 'radio', 'aria-checked': st.filtroAvisos === id ? 'true' : 'false', 'data-filtro': id }, () => {
        if (st.filtroAvisos === id) return;
        st.filtroAvisos = id;
        st.avisosCursor = null;
        carregarAvisos(v, { mais: false });
      });
      return b;
    }));
  const totalNl = resumoNaoLidos(st).total;
  const acaoLote = souPessoa() && totalNl
    ? botao(st.avisosMarcando ? 'Marcando…' : 'Marcar todos como lidos', {
      classe: 'fantasma pequeno', 'data-acao': 'avisos-lidos', disabled: st.avisosMarcando,
    }, () => marcarTodosLidos(v))
    : null;
  const topo = h('div.n3a-porti-topo', filtro, acaoLote, h('span.n3a-push-slot'));
  preencherPush(topo.querySelector('.n3a-push-slot'));
  const carga = st.situacao.avisos === 'ok' ? null : estadoCarga(v, 'avisos', '', '');
  if (st.situacao.avisos === 'ausente') return h('section.n3a-porti-sec', { 'data-estado-n3a': 'ausente' }, topo);
  const vazioTxt = st.filtroAvisos === 'todos'
    ? 'Nenhum aviso do núcleo.'
    : st.filtroAvisos === 'precisa_de_ti'
      ? 'Nenhum aviso de atenção ou crítico pendente.'
      : st.filtroAvisos === 'pessoas'
        ? 'Nenhum aviso de pessoas.'
        : st.filtroAvisos === 'rotinas'
          ? 'Nenhum aviso de rotinas.'
          : 'Nenhum aviso não lido.';
  const buscandoMais = !!st.avisosMaisSeq;
  const rodape = st.avisosCursor && st.situacao.avisos === 'ok'
    ? h('div.n3a-avisos-rodape',
      botao(buscandoMais ? 'Carregando…' : 'Carregar mais avisos', {
        classe: 'pequeno n3a-avisos-mais',
        'data-acao': 'avisos-mais',
        disabled: buscandoMais,
        'aria-busy': buscandoMais ? 'true' : undefined,
      }, () => carregarAvisos(v, { mais: true })))
    : null;
  const corpo = lista.length
    ? h('ul.lista', { 'aria-label': 'Avisos do núcleo' }, lista.map((a) => h('li.porti-item', cartaoAviso(v, a))))
    : carga || h('div.estado-vazio', { 'data-vazio': 'n3a-avisos' }, h('p', vazioTxt));
  const barraLote = souPessoa() && totalNl >= 2 && lista.filter(avisoNaoLido).length >= 2
    ? h('div.porti-lote-barra', { role: 'region', 'aria-label': 'Ações em lote de avisos' },
      h('span', `${totalNl} avisos não lidos`),
      botao(st.avisosMarcando ? 'Marcando…' : 'Marcar todos lidos', {
        classe: 'primario pequeno', 'data-acao': 'avisos-lote-lidos', disabled: st.avisosMarcando,
      }, () => marcarTodosLidos(v)))
    : null;
  return h('section.n3a-porti-sec', { 'data-estado-n3a': st.situacao.avisos }, topo, corpo, barraLote, rodape);
}

export function cartaoAviso(v, a) {
  // Aviso de segurança (origem_tipo "seguranca", ex.: aparelho novo na primeira entrada, WIRE-1b-b2):
  // selo próprio; título, detalhe, gravidade, criado_em (segundos) e rota_destino vêm do servidor.
  const grav = gravidadeAviso(a);
  const seg = a.origem_tipo === 'seguranca';
  const cat = seg ? 'segurança' : txt(a.categoria || a.tipo, 'aviso');
  const tom = seg || grav === 'critico' || /falha|erro|acesso/.test(cat)
    ? 'erro'
    : grav === 'atencao' || /cota|latencia|limite/.test(cat)
      ? 'vez'
      : 'marca';
  const horaStr = formatarHoraAviso(a.criado_em || a.atualizado_em);
  const detalheTxt = txt(a.detalhe || a.texto).trim();
  const longo = detalheEhLongo(detalheTxt);
  const expSet = v && v.n3a && v.n3a.avisosExpandidos instanceof Set ? v.n3a.avisosExpandidos : null;
  const chaveId = txt(a.id);
  let expandido = !!(expSet && chaveId && expSet.has(chaveId));
  let detEl = null;
  let btExpandir = null;
  if (detalheTxt) {
    detEl = revelado(`p.apoio.n3a-aviso-det${longo && !expandido ? '.truncado' : ''}`, detalheTxt.slice(0, 2000));
    if (longo) {
      btExpandir = botao(expandido ? 'Ver menos' : 'Ver mais', {
        classe: 'fantasma pequeno n3a-aviso-mais',
        'data-acao': 'aviso-expandir',
        'aria-expanded': expandido ? 'true' : 'false',
      }, () => {
        expandido = !expandido;
        if (expSet && chaveId) {
          if (expandido) expSet.add(chaveId);
          else expSet.delete(chaveId);
        }
        detEl.classList.toggle('truncado', !expandido);
        btExpandir.textContent = expandido ? 'Ver menos' : 'Ver mais';
        btExpandir.setAttribute('aria-expanded', expandido ? 'true' : 'false');
        // recolheu numa largura em que o texto já cabe (a janela cresceu com ele aberto): o botão some
        if (!expandido && detEl.parentNode) ajustarVerMaisAvisos(detEl.parentNode);
      });
    }
  }
  const dest = resolverDestinoAviso(a);
  const sessaoExtra = (!dest || dest.tipo !== 'sessao') ? resolverSessaoDoAviso(a) : '';
  let btAbrir = null;
  let btSecundario = null;
  if (dest) {
    if (dest.tipo === 'sessao') {
      btAbrir = botao(dest.rotulo, {
        classe: 'fantasma pequeno',
        ...(dest.rotulo === 'Abrir chat' ? { icone: 'conversas' } : {}),
        'data-abrir-sessao': dest.sessao,
        ...(dest.rota ? { 'data-rota-destino': dest.rota } : {}),
      }, (e) => emitir('abrir-sessao', { sessao: dest.sessao, origem: e.currentTarget }));
      if (dest.secundario && dest.secundario.tipo === 'vista') {
        const sec = dest.secundario;
        btSecundario = botao(sec.rotulo, {
          classe: 'fantasma pequeno',
          'data-abrir-vista': sec.vista,
          ...(sec.rota ? { 'data-rota-destino': sec.rota } : {}),
        }, () => {
          if (sec.cli) emitir('focar-login-cli', { cli: sec.cli });
          emitir('navegar', { vista: sec.vista, subvista: sec.subvista || null });
        });
      }
    } else if (dest.tipo === 'vista') {
      btAbrir = botao(dest.rotulo, {
        classe: 'fantasma pequeno',
        'data-abrir-vista': dest.vista,
        ...(dest.rota ? { 'data-rota-destino': dest.rota } : {}),
      }, () => {
        if (dest.cli) emitir('focar-login-cli', { cli: dest.cli });
        emitir('navegar', { vista: dest.vista, subvista: dest.subvista || null });
      });
    } else if (dest.tipo === 'externo') {
      btAbrir = h('a.botao.fantasma.pequeno', {
        href: dest.url,
        target: '_blank',
        rel: 'noopener noreferrer',
        'data-rota-destino': dest.rota,
      }, dest.rotulo);
    } else if (dest.tipo === 'rota') {
      btAbrir = botao(dest.rotulo, {
        classe: 'fantasma pequeno',
        'data-rota-destino': dest.rota,
      }, () => {
        if (typeof location !== 'undefined' && typeof location.assign === 'function') location.assign(dest.rota);
      });
    }
  }
  const btChatExtra = sessaoExtra
    ? botao('Abrir chat', {
      classe: 'fantasma pequeno',
      icone: 'conversas',
      'data-abrir-sessao': sessaoExtra,
    }, (e) => emitir('abrir-sessao', { sessao: sessaoExtra, origem: e.currentTarget }))
    : null;
  const gravRot = grav === 'critico' ? 'Crítico' : grav === 'atencao' ? 'Atenção' : '';
  return h(`article.cartao.n3a-aviso${a.lido ? '.lido' : ''}`, { 'data-aviso': chaveId, 'data-gravidade': grav },
    h('div.n3a-aviso-cab',
      h(`span.selo.${tom}`, cat),
      gravRot ? h(`span.n3a-aviso-grav.${grav}`, { 'data-gravidade-rotulo': grav }, gravRot) : null,
      Number(a.ocorrencias) > 1 ? h('span.apoio.num', `${Number(a.ocorrencias)}×`) : null,
      horaStr ? h('span.apoio.n3a-aviso-hora', horaStr) : null),
    revelado('strong.n3a-aviso-tit', txt(a.titulo || a.mensagem, 'Aviso')),
    detEl,
    btExpandir,
    h('div.acoes',
      !a.lido && souPessoa() ? botao('Marcar como lido', { classe: 'pequeno', 'data-acao': 'aviso-lido' }, (ev) => marcarAvisoLidoComDesfazer(v, a, ev && ev.currentTarget)) : null,
      btChatExtra,
      btAbrir,
      btSecundario,
    ));
}

/**
 * C6-16.3 / C6-18: conta completa marca em lote por POST /por-ti/avisos/marcar-lidos;
 * conta so_apps ou aparelho de leitura (403 ali) marca um a um por POST /leituras.
 * `todos`: um pedido só zera os não lidos da pessoa; `ids` é o que está na tela e serve a quem marca um a um.
 */
async function marcarLidos(v, ids, { todos = false } = {}) {
  const vistos = new Set();
  const limpos = [];
  for (const x of Array.isArray(ids) ? ids : []) {
    if (typeof x !== 'string' && typeof x !== 'number') continue;
    const s = String(x).trim();
    if (!s || vistos.has(s)) continue;
    vistos.add(s);
    limpos.push(s);
  }
  if (!limpos.length && !todos) return;
  let porLeituras = marcaUmAUm();
  let ultContadores = null;
  let marcados = 0;
  try {
    if (!porLeituras) {
      const lotes = todos ? [{ filtro: 'nao_lidos' }] : [];
      if (!todos) for (let i = 0; i < limpos.length; i += 200) lotes.push({ ids: limpos.slice(i, i + 200) });
      try {
        for (const corpo of lotes) {
          const r = await new Intencao().executar('/api/v1/por-ti/avisos/marcar-lidos', { metodo: 'POST', corpo });
          if (r && r.dados && r.dados.contadores && typeof r.dados.contadores === 'object') ultContadores = r.dados.contadores;
          marcados += Number(r && r.dados && r.dados.marcados) || 0;
        }
        // tudo marcado numa transação só: não sobrou nenhum, ainda que o contador do servidor guarde sobra
        if (todos && ultContadores) ultContadores = { ...ultContadores, nao_lidos_total: 0, nao_lidos_rotinas: 0, nao_lidos_criticos: 0 };
      } catch (e) {
        if (!(e instanceof ErroApi && e.status === 403)) throw e;
        porLeituras = true;
      }
    }
    if (porLeituras) {
      for (const id of limpos) {
        // sair no meio: para aqui, sem mandar mais nada com a sessão que está caindo
        if (!podeLer()) return;
        const r = await comSinal((sinal) => new Intencao().executar('/api/v1/leituras', { metodo: 'POST', corpo: { recurso_tipo: 'aviso', recurso_id: id }, sinal }));
        if (r && r.dados && r.dados.contadores && typeof r.dados.contadores === 'object') ultContadores = r.dados.contadores;
        marcados++;
      }
    }
    let marcadosLocais = 0;
    const conjunto = new Set(limpos);
    for (const a of v.n3a.dados.avisos) {
      if (a && conjunto.has(String(a.id)) && !a.lido) {
        a.lido = true;
        marcadosLocais++;
      }
    }
    if (ultContadores) {
      v.n3a.avisosContadores = ultContadores;
    } else if (totalNaoLidosServidor(v.n3a) !== null) {
      v.n3a.avisosContadores = {
        ...v.n3a.avisosContadores,
        nao_lidos_total: Math.max(0, totalNaoLidosServidor(v.n3a) - marcadosLocais),
      };
    }
    if (todos) avisar(marcados === 1 ? '1 aviso marcado como lido.' : `${FMT_NUMERO.format(marcados)} avisos marcados como lidos.`);
    const filtroAtual = v.n3a.filtroAvisos;
    const restamVisiveis = filtrarAvisosLocal(v.n3a.dados.avisos, filtroAtual).length;
    if (!restamVisiveis && v.n3a.avisosCursor && (filtroAtual === 'nao_lidos' || filtroAtual === 'precisa_de_ti')) {
      carregarAvisos(v, { mais: false });
      return;
    }
    v.render();
  } catch (e) {
    if (e && e.name === 'AbortError') return;
    if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo || 'erro'})`, true);
  }
}

async function preencherPush(slot) {
  if (!slot) return;
  let m;
  try {
    m = await import('./n3a-pwa.js');
  } catch {
    return;
  }
  if (!m.pushDisponivel()) return;
  // ligado:false (sem chave VAPID no servidor) ou rota ausente: não oferece push
  const vapid = await m.estadoPush().catch(() => ({ ligado: false }));
  if (!vapid.ligado || !slot.isConnected) return;
  const ativo = await m.pushAtivo().catch(() => false);
  const bt = botao(ativo ? 'Avisos neste aparelho: ligados' : 'Receber avisos neste aparelho', { classe: 'fantasma pequeno', 'aria-pressed': ativo ? 'true' : 'false', 'data-acao': 'push' }, async () => {
    bt.disabled = true;
    try {
      if (bt.getAttribute('aria-pressed') === 'true') {
        await m.cancelarPush();
        bt.setAttribute('aria-pressed', 'false');
        bt.textContent = 'Receber avisos neste aparelho';
      } else {
        await m.assinarPush(vapid);
        bt.setAttribute('aria-pressed', 'true');
        bt.textContent = 'Avisos neste aparelho: ligados';
      }
    } catch (e) {
      avisar(e instanceof ErroApi ? mensagemAmigavel(e) : txt(e && e.message, 'Não deu para ligar os avisos.'), true);
    } finally {
      bt.disabled = false;
    }
  });
  const pref = botao('Preferências de avisos', { classe: 'fantasma pequeno', 'data-acao': 'push-preferencias' }, () => dialogoPreferencias(m));
  slot.replaceChildren(bt, ' ', pref);
}

const CATEGORIAS = [['duvida', 'Dúvidas dos agentes'], ['permissao', 'Pedidos de permissão'], ['aviso', 'Avisos'], ['entrega', 'Envios esperando confirmação']];
const paraHora = (min) => (min === null ? '' : `${String(Math.floor(min / 60)).padStart(2, '0')}:${String(min % 60).padStart(2, '0')}`);
const deHora = (t) => {
  const m = /^(\d{2}):(\d{2})$/.exec(t || '');
  return m ? Number(m[1]) * 60 + Number(m[2]) : null;
};

/** CM-26: categorias, janela de silêncio e fuso (lista fechada do servidor). PUT troca o conjunto inteiro. */
export async function dialogoPreferencias(m) {
  let p;
  try {
    p = await m.lerPreferencias();
  } catch (e) {
    if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`, true);
    return null;
  }
  const caixas = CATEGORIAS.map(([k, rot]) => {
    const c = h('input', { type: 'checkbox', 'data-pref': k });
    c.checked = p[k];
    return [k, c, h('label.n3a-ciente', c, h('span', rot))];
  });
  const ini = h('input.campo', { type: 'time', 'aria-label': 'Silêncio começa', 'data-pref': 'silencio_inicio_min', value: paraHora(p.silencio_inicio_min) });
  const fim = h('input.campo', { type: 'time', 'aria-label': 'Silêncio termina', 'data-pref': 'silencio_fim_min', value: paraHora(p.silencio_fim_min) });
  const fusos = [...m.FUSOS];
  if (!fusos.includes(p.fuso_iana)) fusos.push(p.fuso_iana);
  const fuso = h('select.campo', { 'aria-label': 'Fuso', 'data-pref': 'fuso_iana' }, fusos.map((f) => h('option', { value: f }, f)));
  fuso.value = p.fuso_iana;
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  const int = { ocupado: false };
  const dlg = abrirDialogo({
    titulo: 'Avisos neste aparelho',
    classe: 'n3a-prefs',
    corpo: [
      h('fieldset.n3a-perg-etapa', h('legend', 'O que chega por push'), caixas.map((x) => x[2])),
      h('fieldset.n3a-perg-etapa', h('legend', 'Silêncio (sem push nesse horário)'),
        h('label.n3a-campo', h('span', 'Começa'), ini), h('label.n3a-campo', h('span', 'Termina'), fim)),
      h('label.n3a-campo', h('span', 'Fuso do silêncio'), fuso),
      erro,
    ],
    rodape: [
      botao('Cancelar', {}, () => dlg.close()),
      botao('Salvar', { classe: 'primario', 'data-acao': 'push-preferencias-salvar' }, async () => {
        if (int.ocupado) return;
        const novo = { fuso_iana: fuso.value, silencio_inicio_min: deHora(ini.value), silencio_fim_min: deHora(fim.value) };
        for (const [k, c] of caixas) novo[k] = c.checked;
        int.ocupado = true;
        try {
          await m.gravarPreferencias(novo);
          avisar('Preferências de avisos salvas.');
          dlg.close();
        } catch (e) {
          if (!(e instanceof ErroApi && e.status === 401)) mostrar(erro, e instanceof ErroApi ? `${mensagemAmigavel(e)}${e.codigo ? ` (${e.codigo})` : ''}` : txt(e && e.message, 'Não deu para salvar.'));
        } finally {
          int.ocupado = false;
        }
      }),
    ],
  });
  return dlg;
}

function marcarAvisoLidoComDesfazer(v, a, bt) {
  const atraso = v && Number.isFinite(v.n3aAvisoDesfazerMs) ? v.n3aAvisoDesfazerMs : 5000;
  if (!a || atraso <= 0 || !v || !v.n3a) return marcarLidos(v, [a && a.id]);
  const st = v.n3a;
  st.desfazeres ||= new Set();
  const prevLido = Boolean(a.lido);
  const prevLidoEm = a.lido_em;
  const contPrev = st.avisosContadores ? { ...st.avisosContadores } : null;
  const card = bt && typeof bt.closest === 'function' ? bt.closest('.porti-item') : null;
  a.lido = true;
  if (st.avisosContadores && Number.isFinite(Number(st.avisosContadores.nao_lidos_total))) {
    st.avisosContadores = { ...st.avisosContadores, nao_lidos_total: Math.max(0, Number(st.avisosContadores.nao_lidos_total) - 1) };
  }
  const itemDesf = { timer: null, feito: false, confirmar: null, cancelar: null };
  itemDesf.confirmar = () => {
    if (itemDesf.feito) return;
    itemDesf.feito = true;
    if (itemDesf.timer) clearTimeout(itemDesf.timer);
    st.desfazeres.delete(itemDesf);
    a.lido = prevLido;
    a.lido_em = prevLidoEm;
    if (contPrev) st.avisosContadores = contPrev;
    marcarLidos(v, [a.id]);
  };
  itemDesf.cancelar = (redesenhar = true) => {
    if (itemDesf.feito) return;
    itemDesf.feito = true;
    if (itemDesf.timer) clearTimeout(itemDesf.timer);
    st.desfazeres.delete(itemDesf);
    a.lido = prevLido;
    a.lido_em = prevLidoEm;
    if (contPrev) st.avisosContadores = contPrev;
    if (redesenhar) v.render();
  };
  st.desfazeres.add(itemDesf);
  const posSaida = () => {
    if (!itemDesf.feito) v.render();
  };
  if (card) {
    card.setAttribute('data-saindo', '1');
    animarSaida(card, posSaida, { duracao: 150 });
  } else {
    posSaida();
  }
  itemDesf.timer = setTimeout(() => itemDesf.confirmar(), atraso);
  if (itemDesf.timer && typeof itemDesf.timer.unref === 'function') itemDesf.timer.unref();
  avisar('Aviso marcado como lido.', {
    duracaoMs: atraso,
    acaoRotulo: 'Desfazer',
    aoAcao: () => itemDesf.cancelar(true),
  });
}
export { marcarLidos };
