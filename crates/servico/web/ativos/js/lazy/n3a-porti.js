// N3-A · Por ti completo (CADERNO-TELA-N3b W-83 + EM-N3b/EM-T5): Dúvidas, Avisos e Envios do núcleo
// (GET /api/v1/por-ti/{duvidas,avisos,envios}), somados ao que a tela já mostra (permissões e as
// dúvidas do Orquestrador em /api/orq). Estende a VistaPorTi sem reescrever: ganha a sub-aba
// "Envios", as seções do núcleo e os contadores somados. Tudo que vem de agente ou app passa por
// revelação M-73; responder exige pessoa (S-24) e manda o `resumo` do item como veio.
// CSP C-8 / Trusted Types: só h() e textContent.

import { h, botao, limpar } from '../dom.js';
import { chamar, novaChave, Intencao, ErroApi, mensagemAmigavel, enc } from '../api.js';
import { rascunhosDuvida, duvidasDescartadas, descartarDuvidaOtimista } from '../vistas.js';
import { abrirDialogo, avisar, confirmar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { estado, emitir, ouvir, vistaVisivel, pendente, sessaoParada, duvidaAberta, podeEscrever, respostaDuvida } from '../estado.js';
import { resolverIdSessao } from './sessao-id.js';
import { criarAvatar } from '../avatar.js';
import { txt, tempoRelativo, PRODUTO, bytesUtf8, FMT_NUMERO } from '../util.js';
import { garantirCss, inserirAntes, dialogoSegredo, ligarAlertaSegredo } from './n3a-compositor.js';
import { marcarLeitura, podeLer, comSinal } from './n3a-leituras.js';
import { secaoCoordenacao, contarPrecisaAcao, limparEnvios, itensComCoordenacao } from './n3a-coordenacao.js';
import { criarContagemDesfazer, DESFAZER_MS, vincularArquivosNaDuvida } from './n3a-conversa.js';
import { ligarSimbolos } from './simbolos-agentes.js';
import {
  motivoEsperaSessao, rotuloEsperandoOk, entregaLigaSessao, orqEsperandoOk, garantirCssLembrete, ligarCasca,
} from './n3a-lembrete.js';
import { podeAprovarSubidaOk, entregasParaAprovarSessao, aprovarSubidaOk } from './n3a-subir-ok.js';
import { iniciarTextoChat } from './n3a-texto-chat.js';
import { renderizarMarkdown } from './markdown-doc.js';
import { ligarAudioNoCampo } from './n3a-ditado.js';
import { ouvirTexto } from './n3a-narrador.js';
import { garantirCssTopo } from './n3a-topo-conversa.js';
import { listaNoLugar, desenharNoLugar, lugarNaTela, voltarAoLugar } from './lugar-na-tela.js';
import {
  resolverIdentidadeConversa, resolverColaboradores, criarBotaoCopiarId,
  criarSeloAgenteIdent, criarFaixaColaboradores, criarAvatarEspecialista,
} from './n3a-identidade-conversa.js';
import {
  sincronizarPermissoesNaDuvida,
  decidirPedidoS24,
  coletarPermissoesDaDuvida,
  permissaoPendente,
} from './n3a-duvida-permissoes.js';
import { acoesFiscaisDaDuvida, executarAcaoFiscalDuvida, conflitoDuvidaJaEncerrada } from './n3a-duvida-conversa.js';
import {
  resolverPlanoOpcaoDuvida,
  executarPlanoOpcaoDuvida,
  sincronizarAcoesNaDuvida,
} from './n3a-duvida-acoes.js';
import { sincronizarChavesNaDuvida } from './n3a-duvida-chaves.js';
import { pedidoSshAntigo, criarFaixaLimparSsh } from './n3a-ssh-limpar.js';

const okConcluidos = new Set();
const entregaveisConferidos = new Set();

/**
 * Reúne sessões concluídas sem subida marcadas pelo servidor com `conferir: true`
 * (`estado.orqEstado.conversas`), ordenadas da mais recente para a mais antiga.
 */
export function coletarEntregaveis({
  orqEstado = estado.orqEstado,
  sessoes = [...estado.sessoes.values()],
  conferidos = entregaveisConferidos,
} = {}) {
  const convs = orqEstado && Array.isArray(orqEstado.conversas) ? orqEstado.conversas : [];
  const listaSessoes = Array.isArray(sessoes) ? sessoes.filter(Boolean) : [];
  const itens = [];
  for (const c of convs) {
    if (!c || typeof c !== 'object' || c.conferir !== true) continue;
    const cid = Number(c.id);
    if (!Number.isFinite(cid) || cid <= 0) continue;
    if (c.subida !== null && c.subida !== undefined) continue;
    if (conferidos && conferidos.has(String(cid))) continue;
    const sidRaw = typeof c.sessao === 'string' ? c.sessao.trim() : '';
    const sesMatch = listaSessoes.find((s) => (
      (sidRaw && String(s.sessao || '') === sidRaw)
      || entregaLigaSessao({ conversa_id: cid, sessao: sidRaw }, s)
    )) || null;
    const sid = (sesMatch && txt(sesMatch.sessao).trim()) || sidRaw;
    itens.push({
      id: cid,
      chave: `entregavel:${cid}`,
      conversa: c,
      sessaoObj: sesMatch,
      sessao: sid,
      titulo: txt(c.titulo || (sesMatch && sesMatch.titulo) || c.area || `Conversa #${cid}`),
      resumo: txt(c.resumo).trim() || 'Resposta pronta para conferir no chat.',
      area: txt(c.area).trim(),
      agente: txt(c.agente || (sesMatch && sesMatch.agente)).trim(),
      quando: c.conferir_em || (sesMatch && sesMatch.ultima_atividade) || null,
    });
  }
  itens.sort((a, b) => (Number(b.quando) || 0) - (Number(a.quando) || 0) || b.id - a.id);
  return itens;
}

async function marcarEntregavelConferido(v, it) {
  if (!it || !Number.isFinite(it.id) || it.id <= 0) return;
  const k = String(it.id);
  const tinha = it.conversa && it.conversa.conferir === true;
  entregaveisConferidos.add(k);
  if (it.conversa) it.conversa.conferir = false;
  v.render();
  emitir('contador');
  const finalizar = () => {
    avisar('Entregável conferido.');
    emitir('orq-estado');
    emitir('contador');
  };
  try {
    await chamar('/api/orq/conversas/conferir-todas', {
      metodo: 'POST',
      corpo: { ids: [it.id] },
      chave: novaChave(),
    });
    finalizar();
  } catch (e) {
    if (e && (e.status === 404 || e.status === 409)) {
      finalizar();
      return;
    }
    entregaveisConferidos.delete(k);
    if (it.conversa && tinha) it.conversa.conferir = true;
    v.render();
    emitir('contador');
    avisar(mensagemAmigavel(e), 'erro');
  }
}

async function marcarTodosEntregaveisConferidos(v, itens) {
  const lote = (Array.isArray(itens) ? itens : []).filter((it) => it && Number.isFinite(it.id) && it.id > 0).slice(0, 200);
  if (!lote.length) return;
  const anteriores = [];
  for (const it of lote) {
    const k = String(it.id);
    anteriores.push([it, k, Boolean(it.conversa && it.conversa.conferir)]);
    entregaveisConferidos.add(k);
    if (it.conversa) it.conversa.conferir = false;
  }
  v.render();
  emitir('contador');
  try {
    await chamar('/api/orq/conversas/conferir-todas', {
      metodo: 'POST',
      corpo: { ids: lote.map((it) => it.id) },
      chave: novaChave(),
    });
    avisar(lote.length === 1 ? 'Entregável conferido.' : `${lote.length} entregáveis conferidos.`);
    emitir('orq-estado');
    emitir('contador');
  } catch (e) {
    for (const [it, k, tinha] of anteriores) {
      entregaveisConferidos.delete(k);
      if (it.conversa && tinha) it.conversa.conferir = true;
    }
    v.render();
    emitir('contador');
    avisar(mensagemAmigavel(e), 'erro');
  }
}

function marcarDuvidaEncerradaLocal(v, d, estadoAlvo = 'respondida', respTexto = 'respondida') {
  const id = d && d.id !== undefined && d.id !== null ? String(d.id) : '';
  if (!id) return;
  respostaDuvida.set(id, { resp: String(respTexto || 'respondida'), ok: true, em: Date.now() });
  const duvN3a = v && v.n3a && v.n3a.dados && Array.isArray(v.n3a.dados.duvidas) ? v.n3a.dados.duvidas : [];
  const duvN3aEst = estado.n3aPorTi && Array.isArray(estado.n3aPorTi.duvidas) ? estado.n3aPorTi.duvidas : [];
  for (const x of [d, ...(Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : []), ...duvN3a, ...duvN3aEst]) {
    if (x && String(x.id) === id) {
      x.respondida = true;
      x.estado = estadoAlvo;
    }
  }
  rascunhosDuvida.delete(id);
  if (v && v.duvEls) v.duvEls.delete(id);
  if (v && v.n3a && v.n3a.cartoes) v.n3a.cartoes.delete(`d:${id}`);
}

function duvidasVisiveis(st) {
  const agora = Date.now();
  const idsOrq = new Set(
    (Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : [])
      .filter((d) => d && d.id !== undefined && d.id !== null)
      .map((d) => String(d.id)),
  );
  return (st && st.dados && Array.isArray(st.dados.duvidas) ? st.dados.duvidas : [])
    .filter((d) => {
      if (!d || d.respondida || (d.estado && d.estado !== 'aberta')) return false;
      const id = String(d.id);
      const eco = respostaDuvida.get(id);
      if (eco && eco.ok && agora - eco.em < 6e4) return false;
      return !duvidasDescartadas.has(id) && !idsOrq.has(id);
    });
}

function resolverUrlConcluirOk(it) {
  if (!it) return '';
  const ses = it.sessao ? estado.sessoes.get(it.sessao) : null;
  const cidRaw = (it.entrega && it.entrega.conversa_id)
    ?? (it.sessaoObj && it.sessaoObj.orq && it.sessaoObj.orq.conversa_id)
    ?? (ses && ses.orq && ses.orq.conversa_id);
  const cid = cidRaw !== undefined && cidRaw !== null ? String(cidRaw).trim() : '';
  if (/^\d+$/.test(cid) && cid !== '0') return `/api/orq/conversas/${enc(cid)}/concluir`;
  if (it.sessao) return `/api/v1/sessoes/${enc(it.sessao)}/concluir`;
  return '';
}

async function concluirEsperandoOk(v, it, urlConcluir) {
  if (!it || !urlConcluir) return;
  okConcluidos.add(it.chave);
  v.render();
  emitir('contador');
  const marcarOk = () => {
    if (it.sessaoObj && it.sessaoObj.orq) it.sessaoObj.orq.esperando_ok = false;
    const ses = it.sessao ? estado.sessoes.get(it.sessao) : null;
    if (ses && ses.orq) ses.orq.esperando_ok = false;
    avisar('Conversa concluída.');
    emitir('orq-estado');
    emitir('contador');
  };
  try {
    await chamar(urlConcluir, { metodo: 'POST', corpo: {}, chave: novaChave() });
    marcarOk();
  } catch (e) {
    if (e && (e.status === 404 || e.status === 409)) {
      marcarOk();
      return;
    }
    okConcluidos.delete(it.chave);
    v.render();
    emitir('contador');
    avisar(mensagemAmigavel(e), 'erro');
  }
}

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

const avisoNaoLido = (a) => !!a && !a.lido && !a.lido_em;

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
function resolverSessaoPorConversaId(cid, sessoes = [...estado.sessoes.values()], orqEstado = estado.orqEstado) {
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
function agendarAjusteVerMais(v) {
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
const cortarPontas = (s) => cortarFim(cortarInicio(s));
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

const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';

function revelado(tag, texto) {
  const el = h(tag);
  revelarEm(el, texto);
  return el;
}

/** Estado do módulo por vista (dados do núcleo, situação de carga, filtro e paginação de avisos). */
function novoEstado() {
  return {
    dados: { duvidas: [], avisos: [], envios: [], rotinas: [] },
    situacao: { duvidas: 'nunca', avisos: 'nunca', envios: 'nunca' }, // nunca | carregando | ok | erro | ausente
    rotinasTeto: null,
    rotinasTotalPendentes: 0,
    erro: {},
    em: 0,
    filtroAvisos: 'nao_lidos',
    avisosCursor: null,
    avisosContadores: null,
    avisosSeq: 0,
    avisosMaisSeq: 0, // pedido da página seguinte em voo (0 = nenhum)
    avisosRecargaPendente: false,
    avisosFiltroLista: null, // filtro da lista que está na tela: a recarga só funde com a lista do mesmo filtro
    avisosExpandidos: new Set(),
    avisosMarcando: false, // "Marcar todos como lidos" em voo
    carregando: null,
  };
}

function garantirCssPorTi() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a-porti')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', { id: 'css-lazy-n3a-porti', rel: 'stylesheet', href: new URL('../../css/lazy/n3a-porti.css', import.meta.url).href });
  if (document.head) document.head.append(link);
}

/**
 * "Limpar chats antigos" (#102844) no cabeçalho de Por ti e no de Conversas (no celular, só em Por ti: ver o CSS). A
 * vista Conversas mora na Faixa 1, que não cresce: o botão dela entra daqui. O diálogo (orq-conversas.js) só é
 * baixado no clique.
 */
function ligarLimpezaChats(v) {
  const botoes = [];
  for (const raiz of [v.raiz, document.getElementById('vista-conversas')]) {
    const cab = raiz && raiz.querySelector('.vista-cab');
    if (!cab) continue;
    const bt = botao('Limpar chats antigos', { classe: 'fantasma pequeno', 'data-acao': 'limpar-chats' }, async () => {
      const m = await import('./orq-conversas.js');
      m.abrirLimpezaChats({ aoConcluir: () => v.atualizar() });
    });
    inserirAntes(cab, bt, cab.querySelector('.botao'));
    botoes.push(bt);
  }
  const mostrar = () => { for (const b of botoes) b.hidden = !(souPessoa() && podeEscrever()); };
  mostrar();
  for (const e of ['areas-lista', 'area-trocada']) ouvir(e, mostrar);
}

export function ligar(v) {
  if (!v || v.n3a) return;
  garantirCss();
  garantirCssTopo();
  ligarSimbolos(estado.sessoes);
  garantirCssLembrete();
  garantirCssPorTi();
  ligarCasca();
  iniciarTextoChat();
  const st = novoEstado();
  v.n3a = st;
  v.enriquecerDuvida = renderizarTextoDuvida;
  // sub-abas Entregáveis e Envios ao lado das que já existem
  const primeira = v.abas.values().next().value;
  const barra = primeira && primeira.bt.parentNode;
  if (barra && !v.abas.has('entregaveis')) {
    const cont = h('span.sub-cont', '0');
    const bt = h('button.sub-aba', { type: 'button', role: 'tab', 'aria-selected': 'false', 'data-subvista': 'entregaveis' }, 'Entregáveis', ' ', cont);
    bt.addEventListener('click', () => {
      if (typeof v.confirmarDesfazeres === 'function') v.confirmarDesfazeres();
      v.subvista = 'entregaveis';
      estado.subvista.porti = 'entregaveis';
      for (const [k, obj] of v.abas) obj.bt.setAttribute('aria-selected', k === 'entregaveis' ? 'true' : 'false');
      abrirVista(v);
    });
    const paradasAba = v.abas.get('paradas') || v.abas.get('respondidas');
    inserirAntes(barra, bt, paradasAba && paradasAba.bt);
    v.abas.set('entregaveis', { bt, cont });
  }
  if (barra && !v.abas.has('envios')) {
    const cont = h('span.sub-cont', '0');
    const bt = h('button.sub-aba', { type: 'button', role: 'tab', 'aria-selected': 'false', 'data-subvista': 'envios' }, 'Envios', ' ', cont);
    bt.addEventListener('click', () => {
      if (typeof v.confirmarDesfazeres === 'function') v.confirmarDesfazeres();
      v.subvista = 'envios';
      estado.subvista.porti = 'envios';
      for (const [k, obj] of v.abas) obj.bt.setAttribute('aria-selected', k === 'envios' ? 'true' : 'false');
      abrirVista(v);
    });
    const resp = v.abas.get('respondidas');
    inserirAntes(barra, bt, resp && resp.bt);
    v.abas.set('envios', { bt, cont });
  }
  const definirOrig = v.definirSubvista.bind(v);
  v.definirSubvista = (id) => {
    if (id !== v.subvista && typeof v.confirmarDesfazeres === 'function') v.confirmarDesfazeres();
    if (id === 'envios' || id === 'entregaveis') {
      v.subvista = id;
      estado.subvista.porti = id;
      for (const [k, obj] of v.abas) obj.bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
      return abrirVista(v);
    }
    marcarAbertura(v);
    return definirOrig(id);
  };
  pararLista(v);
  ligarLimpezaChats(v);
  // #105383: a lista troca no lugar, e o corpo também (a base o esvazia e refaz a cada desenho)
  listaNoLugar(v.lista);
  const renderOrig = v.render.bind(v);
  v.render = () => {
    const lugar = lugarNaTela(v.raiz, v.corpo);
    const doc = typeof document !== 'undefined' ? document : null;
    const focoAntes = doc && doc.activeElement && v.corpo && typeof v.corpo.contains === 'function' && v.corpo.contains(doc.activeElement)
      ? doc.activeElement
      : null;
    const selIni = focoAntes && typeof focoAntes.selectionStart === 'number' ? focoAntes.selectionStart : null;
    const selFim = focoAntes && typeof focoAntes.selectionEnd === 'number' ? focoAntes.selectionEnd : null;
    if (v.subvista === 'envios' || v.subvista === 'entregaveis') {
      // a base não conhece Envios nem Entregáveis: a contagem dela roda, mas o corpo é só nosso
      const sub = v.subvista;
      v.subvista = 'permissoes';
      renderOrig();
      v.subvista = sub;
      limpar(v.corpo);
    } else desenharNoLugar(v.corpo, renderOrig);
    depoisDoRender(v);
    if (focoAntes && focoAntes.isConnected && doc && doc.activeElement !== focoAntes && typeof focoAntes.focus === 'function') {
      focoAntes.focus({ preventScroll: true });
      if (selIni !== null && selFim !== null && typeof focoAntes.setSelectionRange === 'function') {
        try { focoAntes.setSelectionRange(selIni, selFim); } catch { /* campo sem seleção */ }
      }
    }
    guardarTela(v);
    voltarAoLugar(lugar);
  };
  ouvir('n3a-porti', () => {
    if (v.raiz && v.raiz.isConnected === false) return;
    carregar(v, true);
  });
  ouvir('n4t-evento', (ev) => {
    if (v.raiz && v.raiz.isConnected === false) return;
    if (!ev || ev.nome !== 'orq.atualizado' || !ev.dados) return;
    const tipo = txt(ev.dados.tipo);
    if (tipo === 'rotina.criada' || tipo === 'rotina.proposta' || tipo === 'rotina.aprovada' || tipo === 'rotina.recusada') {
      carregar(v, true);
    }
  });
  ouvir('n3a-situacao', () => {
    if (v.raiz && v.raiz.isConnected === false) return;
    deFora(v);
  });
  // a largura (e a fonte, quando termina de carregar) muda quantas linhas o detalhe do aviso ocupa
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('resize', () => agendarAjusteVerMais(v));
  }
  if (typeof document !== 'undefined' && document.fonts && document.fonts.ready && typeof document.fonts.ready.then === 'function') {
    document.fonts.ready.then(() => agendarAjusteVerMais(v), () => {});
  }
  const cancelarDesfazeres = () => {
    if (!st.desfazeres) return;
    for (const item of [...st.desfazeres]) {
      if (typeof item === 'function') item(false);
      else if (item && typeof item.cancelar === 'function') item.cancelar(false);
    }
    st.desfazeres.clear();
  };
  const confirmarDesfazeres = () => {
    if (!st.desfazeres || !st.desfazeres.size) return;
    for (const item of [...st.desfazeres]) {
      if (item && typeof item.confirmar === 'function') item.confirmar();
    }
    st.desfazeres.clear();
  };
  v.confirmarDesfazeres = confirmarDesfazeres;
  if (typeof v.podar === 'function') {
    const podarOrig = v.podar.bind(v);
    v.podar = () => {
      confirmarDesfazeres();
      return podarOrig();
    };
  }
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('pagehide', () => confirmarDesfazeres());
  }
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') confirmarDesfazeres();
    });
  }
  ouvir('estado-limpo', () => {
    cancelarDesfazeres();
    okConcluidos.clear();
    entregaveisConferidos.clear();
    rotinasDecididasLocal.clear();
    limparEnvios();
    estado.n3aPorTiAvisos = null;
    estado.n3aPorTi = null;
    Object.assign(st, novoEstado());
    if (st.secao) st.secao.replaceChildren();
    esquecerTela(v, true);
  });
  ouvir('area-trocada', () => {
    cancelarDesfazeres();
    okConcluidos.clear();
    entregaveisConferidos.clear();
    rotinasDecididasLocal.clear();
    estado.n3aPorTiAvisos = null;
    estado.n3aPorTi = null;
    Object.assign(st, novoEstado());
    // nada da área anterior fica na tela: vazia, a vista desenha o que a área nova trouxer
    if (v.corpo) limpar(v.corpo);
    esquecerTela(v);
  });
  // P2 · "Desfazer" de 3 s também nas dúvidas de clique único do Orquestrador (/api/orq) — nunca em permissao.js.
  if (typeof v.cartaoDuvida === 'function') {
    const cartaoOrqOrig = v.cartaoDuvida.bind(v);
    v.cartaoDuvida = (d) => {
      const li = cartaoOrqOrig(d);
      const art = li && li.querySelector ? li.querySelector('article[data-duvida]') : null;
      if (!art) return li;
      const sidOrq = resolverSessaoDaDuvida(d);
      sincronizarBotaoAbrirChatNoCab(art, sidOrq,
        !sidOrq && duvidaDeRotina(d) && duvidaAberta(d) && souPessoa() && podeEscrever() ? { v, d, card: () => art } : null);
      if (art.getAttribute('data-n3a-duvida-wrap') === '1') return li;
      art.setAttribute('data-n3a-duvida-wrap', '1');
      const acoesEl = art.querySelector('.duv-acoes');
      const campo = acoesEl && acoesEl.querySelector('input.campo');
      const btResp = acoesEl && acoesEl.querySelector('button.primario');
      if (acoesEl && campo && btResp && souPessoa() && podeEscrever() && !acoesEl.querySelector('[data-acao="duvida-salvar-chave"]')) {
        const btCofre = botao('Chave', {
          classe: 'fantasma pequeno',
          'data-acao': 'duvida-salvar-chave',
          title: 'Guardar token/credencial no cofre e citar nesta dúvida sem expor o valor',
        }, () => dialogoSegredo({
          campo,
          aoInserir: () => rascunhosDuvida.set(String(d.id), campo.value),
        }));
        inserirAntes(acoesEl, btCofre, btResp);
        ligarAlertaSegredo(campo, art, { antesDe: acoesEl });
      }
      const acoesBts = acoesEl ? [...acoesEl.querySelectorAll('button')] : [];
      let ativo = null;
      const travarLivre = (tr) => {
        if (campo) campo.disabled = tr;
        for (const b of acoesBts) b.disabled = tr;
      };
      if (campo && btResp) {
        campo.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !ativo && !btResp.disabled) {
            e.preventDefault();
            if (typeof btResp.click === 'function') btResp.click();
          }
        });
      }
      const opsWrap = art.querySelector('.perm-opcoes');
      if (!opsWrap) return li;
      const bts = [...opsWrap.querySelectorAll('button')];
      if (!bts.length) return li;
      const slotDesf = h('div.n3a-desfazer-slot', { hidden: true });
      opsWrap.after(slotDesf);
      const acoesFiscais = acoesFiscaisDaDuvida(d);
      bts.forEach((bOrig, idx) => {
        const opTexto = bOrig.textContent || '';
        const acaoFiscal = acoesFiscais.find((a) => a.rotulo === opTexto) || acoesFiscais[idx] || null;
        const planoSubida = !acaoFiscal ? resolverPlanoOpcaoDuvida(d, opTexto) : null;
        const bNovo = botao(opTexto, {
          classe: planoSubida ? 'primario pequeno' : 'pequeno',
          'data-opcao-orq': opTexto,
          'data-executa-acao': planoSubida ? '1' : undefined,
          title: planoSubida ? `Executa agora (${planoSubida.itens.length} item(ns)) e responde a dúvida` : undefined,
        }, () => {
          if (ativo) return;
          for (const b of opsWrap.querySelectorAll('button')) b.disabled = true;
          travarLivre(true);
          if (art && art.setAttribute) art.setAttribute('data-desfazer-ativo', '1');
          st.desfazeres ||= new Set();
          ativo = criarContagemDesfazer({
            rotulo: planoSubida ? `${opTexto} (executar agora)` : opTexto,
            duracaoMs: v.n3aDesfazerMs ?? DESFAZER_MS,
            cont: slotDesf,
            aoConfirmar: async () => {
              if (ativo) st.desfazeres.delete(ativo);
              ativo = null;
              if (art && art.removeAttribute) art.removeAttribute('data-desfazer-ativo');
              try {
                if (acaoFiscal) {
                  const res = await executarAcaoFiscalDuvida(d, acaoFiscal);
                  marcarDuvidaEncerradaLocal(v, d, 'entregue', opTexto);
                  avisar((res && res.resumo) || 'Ação executada.');
                } else if (planoSubida) {
                  const res = await executarPlanoOpcaoDuvida(d, planoSubida, opTexto, { preferirV1: false });
                  if (!res.ok || !res.duvidaRespondida) {
                    for (const b of opsWrap.querySelectorAll('button')) b.disabled = false;
                    travarLivre(false);
                    avisar(res.falhas[0] || 'Alguma ação falhou; confira os detalhes.', true);
                    v.render();
                    return;
                  }
                  marcarDuvidaEncerradaLocal(v, d, 'respondida', opTexto);
                  avisar(`${res.sucessos.length} ação(ões) executada(s) e dúvida respondida.`);
                } else {
                  const corpo = d.modo === 'fiscal-acao' ? { resposta: opTexto, jeito: 'pedido' } : { resposta: opTexto };
                  await chamar(`/api/orq/duvidas/${enc(d.id)}/responder`, { metodo: 'POST', corpo, chave: `orq-duv-${d.id}-${Date.now()}` });
                  marcarDuvidaEncerradaLocal(v, d, 'respondida', opTexto);
                  avisar('Dúvida respondida.');
                }
                emitir('orq-estado');
                emitir('contador');
                v.render();
              } catch (e) {
                const jaEncerrada = e && e.status === 409 && conflitoDuvidaJaEncerrada(e);
                if (jaEncerrada) {
                  marcarDuvidaEncerradaLocal(v, d, acaoFiscal ? 'entregue' : 'respondida', opTexto);
                  avisar('Dúvida já respondida.');
                  emitir('orq-estado');
                  emitir('contador');
                  v.render();
                  return;
                }
                for (const b of opsWrap.querySelectorAll('button')) b.disabled = false;
                travarLivre(false);
                avisar(mensagemAmigavel(e), true);
              }
            },
            aoDesfazer: () => {
              if (ativo) st.desfazeres.delete(ativo);
              ativo = null;
              if (art && art.removeAttribute) art.removeAttribute('data-desfazer-ativo');
              for (const b of opsWrap.querySelectorAll('button')) b.disabled = false;
              travarLivre(false);
              avisar('Envio cancelado.');
            },
          });
          st.desfazeres.add(ativo);
        });
        if (planoSubida) bNovo.append(' ', h('span.n3a-op-exec-tag', '· executa agora'));
        bOrig.replaceWith(bNovo);
      });
      return li;
    };
  }
  if (estado.subvista && (estado.subvista.porti === 'envios' || estado.subvista.porti === 'entregaveis')) {
    v.definirSubvista(estado.subvista.porti);
  }
  else abrirVista(v);
}

// ── Por ti aberto não muda sozinho (Leo, #104982) ────────────────────────────────────────────────
// Redesenhar embaixo de quem escreve ou vai clicar apaga o texto ou faz clicar no item errado. Com a
// aba aberta e itens na tela, o que chega de fora (SSE, recarga, outro aparelho) só acende o
// "Atualizar" com o número de itens novos da sub-aba. A lista muda no "Atualizar" (botão ou
// "Recarregar" do menu da aba), ao reabrir a aba, ao trocar de sub-aba e quando a pessoa age num
// item. Escondida ou vazia, a vista segue em dia. Logo depois de abrir, o que a abertura pediu ainda
// entra, se a pessoa não mexeu na aba nesse meio-tempo (passar o mouse sobre ela já conta). O selo do
// menu e o sino seguem ao vivo. Ação velha (item que mudou noutro lugar) o servidor recusa (S-24).
export const JANELA_ABERTURA_MS = 3000;
const ATUALIZAR_TETO_MS = 15000; // busca do "Atualizar" que não volta não segura o aviso de novidade para sempre
const EVENTOS_AGIR = ['pointerdown', 'touchstart', 'keydown', 'input', 'focusin', 'wheel', 'scroll'];
const NAO_ESCREVE = /^(button|checkbox|radio|submit|reset|file|range|color|image)$/i;

/** Campo de texto com foco dentro de `raiz`: a pessoa está escrevendo ali. */
export function escrevendoEm(raiz) {
  const ae = typeof document !== 'undefined' ? document.activeElement : null;
  if (!ae || !raiz || typeof raiz.contains !== 'function' || !raiz.contains(ae)) return false;
  if (ae.isContentEditable === true) return true;
  const tag = String(ae.tagName || '').toUpperCase();
  return tag === 'TEXTAREA' || tag === 'SELECT' || (tag === 'INPUT' && !NAO_ESCREVE.test(String(ae.type || '')));
}

/** Botão "Atualizar" no cabeçalho e lista parada: `v.fora()` (vistas.js) só desenha se não estiver parada. */
function pararLista(v) {
  if (!v.raiz || typeof v.fora !== 'function') return;
  const p = { vistas: new Set(), abertaEm: Date.now(), mexeuEm: 0, agiuEm: 0, ate: 0, seq: 0 };
  v.parada = p;
  v.contNovas = h('span.contador-vez', { hidden: true, 'aria-hidden': 'true', 'data-porti-novas': '' });
  v.btAtualizar = botao('Atualizar', {
    classe: 'pequeno',
    icone: 'recarregar',
    'data-acao': 'porti-atualizar',
    title: 'Enquanto está aberta, esta aba não muda sozinha. Atualizar mostra o que chegou.',
  }, () => v.atualizar());
  v.btAtualizar.append(v.contNovas);
  const cab = v.raiz.querySelector('.vista-cab');
  if (cab) cab.append(v.btAtualizar);
  if (typeof v.raiz.addEventListener === 'function') {
    const opc = { capture: true, passive: true };
    // agir: clique, toque, tecla, rolagem ou foco; mexer: isso ou só passar o mouse
    for (const ev of EVENTOS_AGIR) v.raiz.addEventListener(ev, () => { p.agiuEm = p.mexeuEm = Date.now(); }, opc);
    v.raiz.addEventListener('pointermove', () => { p.mexeuEm = Date.now(); }, opc);
  }
  const foraOrig = v.fora.bind(v);
  v.fora = () => (congelada(v) ? notarParada(v) : foraOrig());
  const buscarBase = typeof v.atualizar === 'function' ? v.atualizar.bind(v) : () => null;
  v.atualizar = () => atualizar(v, buscarBase);
}

/** Aberta, com itens e fora da janela de abertura (ou a pessoa já mexeu nela): a lista não muda sozinha. */
export function congelada(v) {
  const p = v.parada;
  if (!p || !vistaVisivel(v.raiz) || !v.corpo || !v.corpo.querySelector('.porti-item')) return false;
  if (p.mexeuEm > p.abertaEm || escrevendoEm(v.raiz)) return true;
  return Date.now() - p.abertaEm > JANELA_ABERTURA_MS;
}

/** Mudança que veio de fora (evento, recarga): na VistaPorTi aberta e com itens, só acende o "Atualizar". */
function deFora(v) {
  return typeof v.fora === 'function' ? v.fora() : v.render();
}

/** Lista parada e novidade chegando: o selo e o sino seguem, e o "Atualizar" conta o que é novo. */
function notarParada(v) {
  const st = v.n3a;
  publicarContagens(v, contarNucleo(v));
  // a recarga de 10 s vinha de cada desenho; parada, ela segue pelo que chega de fora
  if (vistaVisivel(v.raiz) && Date.now() - st.em > RECARGA_MS) carregar(v);
  // durante o "Atualizar" o fim da busca decide (sem o número piscar no botão que a pessoa acabou de clicar)
  if (Date.now() < v.parada.ate) return;
  let n = 0;
  for (const k of new Set(chavesNaTela(v))) if (!v.parada.vistas.has(k)) n++;
  mostrarNovidades(v, n);
}

/**
 * Chaves do que a sub-aba aberta mostra (o que a render desenha nela). O que não estava na tela quando ela
 * foi desenhada é novidade; o que saiu (respondido noutro lugar) fica até atualizar e não conta.
 */
export function chavesNaTela(v) {
  const st = v.n3a;
  const sub = v.subvista;
  const tudo = sub === 'tudo';
  const out = [];
  if (tudo || sub === 'permissoes') for (const r of estado.permissoes.values()) if (r && r.p && pendente(r)) out.push(`p:${r.p.pedido}`);
  if (sub === 'permissoes') {
    const pe = coletarPermissoesPorTi(v);
    for (const d of pe.duvidasOrq) out.push(`pd:${d.id}`);
    for (const d of pe.duvidasN3a) out.push(`pnd:${d.id}`);
    for (const e of pe.enviosSsh) out.push(`pne:${e.id}`);
  }
  if (tudo || sub === 'paradas') {
    for (const s of estado.sessoes.values()) if (s && sessaoParada(s)) out.push(`s:${s.sessao}`);
    for (const it of itensComCoordenacao(estado.orqEstado)) out.push(`co:${it.id}`);
  }
  if (tudo || sub === 'duvidas') {
    for (const d of Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : []) {
      if (d && duvidaAberta(d) && !duvidasDescartadas.has(String(d.id))) out.push(`d:${d.id}`);
    }
    for (const d of duvidasVisiveis(st)) out.push(`nd:${d.id}`);
  }
  const envs = st ? st.dados.envios.filter(pendenteEnvio) : [];
  if (tudo || sub === 'envios') {
    for (const r of rotinasPendentesAprovacao(st)) out.push(`rot:${r.id}:${r.atualizado_em ?? ''}`);
    for (const e of envs) out.push(`ne:${e.id}`);
  }
  if (tudo || sub === 'entregaveis') {
    const ents = coletarEntregaveis({ orqEstado: estado.orqEstado, sessoes: [...estado.sessoes.values()] });
    for (const it of ents) out.push(`ent:${it.id}`);
  }
  if (tudo) {
    const oks = coletarEsperandoOk({ orqEstado: estado.orqEstado, sessoes: [...estado.sessoes.values()], enviosPendentes: envs });
    for (const it of oks) if (!okConcluidos.has(it.chave)) out.push(`ok:${it.chave}`);
  }
  if (sub === 'avisos') {
    for (const a of Array.isArray(estado.orqAvisos) ? estado.orqAvisos : []) if (a) out.push(`a:${a.id ?? txt(a.titulo || a.mensagem)}`);
    if (st) for (const a of filtrarAvisosLocal(st.dados.avisos.filter(Boolean), st.filtroAvisos)) out.push(`na:${a.id}`);
  }
  return out;
}

/** Fim de cada desenho: o que ficou na tela é o visto, e o "Atualizar" apaga o número. */
function guardarTela(v) {
  if (!v.parada) return;
  v.parada.vistas = new Set(chavesNaTela(v));
  mostrarNovidades(v, 0);
}

function mostrarNovidades(v, n) {
  v.contNovas.hidden = !n;
  v.contNovas.textContent = n ? String(n) : '';
  v.btAtualizar.setAttribute('aria-label', n ? `Atualizar: ${n} ${n === 1 ? 'item novo' : 'itens novos'}` : 'Atualizar');
}

/** Sair, 401 ou troca de área: nada visto, e nenhum "Atualizar" em voo decide mais nada. */
function esquecerTela(v, sair = false) {
  const p = v.parada;
  if (!p) return;
  p.vistas.clear();
  p.ate = 0;
  p.seq++;
  if (sair) p.mexeuEm = p.agiuEm = 0;
  v.btAtualizar.removeAttribute('aria-busy');
  mostrarNovidades(v, 0);
}

function marcarAbertura(v) {
  if (v.parada) v.parada.abertaEm = Date.now();
}

/** Abrir (ou reabrir) a aba ou uma sub-aba: desenha e abre a janela em que o que a abertura pediu ainda entra. */
function abrirVista(v) {
  marcarAbertura(v);
  return v.render();
}

/**
 * "Atualizar" (botão ou "Recarregar" do menu da aba): desenha já com o que chegou, busca de novo e, se a
 * pessoa não começou a usar a aba enquanto isso (passar o mouse não conta), mostra o que a busca trouxe.
 */
function atualizar(v, buscarBase) {
  const p = v.parada;
  abrirVista(v);
  const inicio = p.abertaEm;
  const seq = ++p.seq;
  p.ate = inicio + ATUALIZAR_TETO_MS;
  v.btAtualizar.setAttribute('aria-busy', 'true');
  return Promise.allSettled([Promise.resolve().then(buscarBase), carregar(v, true)]).then(() => {
    if (seq !== p.seq) return; // um "Atualizar" mais novo (ou a troca de área) decide
    p.ate = 0;
    v.btAtualizar.removeAttribute('aria-busy');
    if (!vistaVisivel(v.raiz)) return;
    if (p.agiuEm > inicio || escrevendoEm(v.raiz)) deFora(v);
    else v.render();
  });
}

function depoisDoRender(v) {
  const st = v.n3a;
  const vis = vistaVisivel(v.raiz);
  if (vis && Date.now() - st.em > RECARGA_MS) carregar(v);
  contadores(v);
  const sub = v.subvista;
  if (vis) setTimeout(() => marcarVistos(v), 0);
  if (sub === 'envios') return limpar(v.corpo, secaoEnvios(v));
  if (sub === 'entregaveis') {
    limpar(v.corpo, secaoEntregaveis(v, false));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  if (sub === 'permissoes') {
    anexarSecao(v, secaoPermissoesNucleo(v));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  if (sub === 'duvidas') {
    anexarSecao(v, secaoDuvidas(v, false));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  if (sub === 'avisos') {
    anexarSecao(v, secaoAvisos(v));
    return agendarAjusteVerMais(v);
  }
  // Fatia R: coordenadora com erro, retornos guardados e passagem de bastão (fluxo.coordenacao)
  if (sub === 'paradas') {
    anexarSecao(v, secaoCoordenacao(() => v.render()));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  if (sub === 'tudo') {
    anexarSecao(v, secaoCoordenacao(() => v.render()));
    const partes = [];
    const secOk = secaoEsperandoOk(v);
    if (secOk) partes.push(secOk);
    const secEnt = secaoEntregaveis(v, true);
    if (secEnt) partes.push(secEnt);
    if (duvidasVisiveis(st).length) partes.push(secaoDuvidas(v, true));
    const envs = st.dados.envios.filter(pendenteEnvio);
    const rotsPend = rotinasPendentesAprovacao(st);
    if (envs.length || rotsPend.length) partes.push(secaoEnvios(v, true));
    if (partes.length) anexarSecao(v, h('div.n3a-porti-tudo', partes));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  enriquecerIdentidadeEColaboradoresPorTi(v);
}

function aplicarIdentidadeNoCartao(art, { sessaoId = '', conversaId = 0, funcionario = '', agente = '' } = {}) {
  if (!art || typeof art.querySelector !== 'function') return;
  const info = sessaoId ? (estado.sessoes.get(sessaoId) || null) : null;
  const ident = resolverIdentidadeConversa(info, { sessaoId, conversaId, funcionario, agente });
  const colabs = resolverColaboradores(info, { sessaoId: ident.sessaoId || sessaoId, conversaId: ident.conversaId || conversaId });
  if (!ident.idCopia && !ident.especialistaNome && !ident.especialistaSlug && !ident.modeloCurto && !colabs.principal && !colabs.colegas.length) {
    return;
  }
  const assinIdent = JSON.stringify([ident, colabs]);
  if (art.getAttribute && art.getAttribute('data-n3a-ident-assin') === assinIdent) return;
  if (art.setAttribute) art.setAttribute('data-n3a-ident-assin', assinIdent);

  const permCabEl = art.querySelector('.perm-cab');
  if (permCabEl && ident.especialistaSlug) {
    const avAtual = permCabEl.querySelector('.av-casulo');
    const chaveAv = `${ident.especialistaSlug}|${JSON.stringify(ident.aparencia || null)}`;
    if (avAtual && typeof avAtual.replaceWith === 'function' && avAtual.getAttribute('data-n3a-av-seed') !== chaveAv) {
      const novoAv = criarAvatarEspecialista(ident.especialistaSlug, 'esperando_permissao', 'm', ident.aparencia, { animar: false });
      novoAv.setAttribute('data-n3a-av-seed', chaveAv);
      avAtual.replaceWith(novoAv);
    }
  }

  const permId = art.querySelector('.perm-id') || art.querySelector('.n3a-ok-cab');
  if (permId) {
    const seloAg = criarSeloAgenteIdent(ident);
    const btId = criarBotaoCopiarId(ident, { compacto: true });
    let wrap = permId.querySelector('.n3a-porti-ident');
    if (seloAg || btId) {
      if (!wrap) {
        wrap = h('div.n3a-porti-ident', { 'data-n3a-porti-ident': '1' });
        permId.append(wrap);
      }
      limpar(wrap, seloAg, btId);
    } else if (wrap) {
      wrap.remove();
    }
  }

  let slotColabs = art.querySelector('.n3a-porti-colabs');
  const faixaColabs = criarFaixaColaboradores(colabs, {
    aoAbrir: (sid, origem) => emitir('abrir-sessao', { sessao: sid, origem }),
  });
  if (faixaColabs) {
    if (!slotColabs) {
      slotColabs = h('div.n3a-porti-colabs', { 'data-n3a-porti-colabs': '1' });
      const permCab = art.querySelector('.perm-cab') || art.querySelector('.n3a-ok-cab');
      if (permCab && typeof permCab.after === 'function') permCab.after(slotColabs);
      else art.append(slotColabs);
    }
    slotColabs.hidden = false;
    limpar(slotColabs, faixaColabs);
  } else if (slotColabs) {
    slotColabs.remove();
  }
}

/**
 * Injeta selo claro do agente/especialista, botão copiar #ID e faixa de colaboradores
 * nos cartões de Por ti (permissões, dúvidas, paradas e esperando ok), sem perder foco.
 */
export function enriquecerIdentidadeEColaboradoresPorTi(v) {
  if (!v || !v.corpo || typeof v.corpo.querySelectorAll !== 'function') return;
  for (const art of v.corpo.querySelectorAll('article.permissao[data-pedido]')) {
    const pedId = art.getAttribute('data-pedido');
    const reg = pedId ? estado.permissoes.get(pedId) : null;
    const sessaoId = reg && reg.p ? txt(reg.p.sessao).trim() : '';
    if (sessaoId) {
      aplicarIdentidadeNoCartao(art, { sessaoId });
      sincronizarBotaoAbrirChatNoCab(art, sessaoId);
      for (const bt of [...art.querySelectorAll('button[data-abrir-sessao]')]) {
        const pai = bt.parentNode;
        if (pai && pai.classList && pai.classList.contains('acoes') && bt.getAttribute('data-abrir-sessao') === sessaoId) {
          bt.remove();
          if (!pai.children.length) pai.remove();
        }
      }
    }
  }
  const duvOrq = Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : [];
  const duvN3a = v.n3a && v.n3a.dados && Array.isArray(v.n3a.dados.duvidas) ? v.n3a.dados.duvidas : [];
  const envPendentes = v.n3a && v.n3a.dados && Array.isArray(v.n3a.dados.envios)
    ? v.n3a.dados.envios.filter(pendenteEnvio)
    : [];
  const marcarDuvidaRespondidaLocal = (id) => {
    const idStr = String(id);
    for (const x of duvOrq) if (x && String(x.id) === idStr) { x.respondida = true; x.estado = 'respondida'; }
    for (const x of duvN3a) if (x && String(x.id) === idStr) { x.respondida = true; x.estado = 'respondida'; }
    if (v.duvEls) v.duvEls.delete(idStr);
    if (v.n3a && v.n3a.cartoes) v.n3a.cartoes.delete(`d:${idStr}`);
  };
  for (const art of v.corpo.querySelectorAll('article.permissao.duvida[data-duvida]')) {
    const did = art.getAttribute('data-duvida');
    const dBase = duvOrq.find((x) => x && String(x.id) === String(did)) || null;
    if (dBase) {
      const dAlt = duvN3a.find((x) => x && String(x.id) === String(did)) || null;
      const d = mesclarPermissoesDuvida(dBase, dAlt);
      const sid = resolverSessaoDaDuvida(d);
      aplicarIdentidadeNoCartao(art, {
        sessaoId: sid,
        conversaId: d.conversa_id || d.conversaId || 0,
        funcionario: d.funcionario || '',
        agente: d.agente || '',
      });
      sincronizarPermissoesNaDuvida(art, d, {
        sessaoId: sid,
        enviosPendentes: envPendentes,
        preferirV1: false,
        lerTextoLivre: () => {
          const inp = art.querySelector('.duv-acoes input.campo');
          return inp ? inp.value : '';
        },
        aoDuvidaRespondida: () => {
          marcarDuvidaRespondidaLocal(d.id);
          v.render();
        },
        aoMudar: () => v.render(),
      });
      sincronizarAcoesNaDuvida(art, d, {
        preferirV1: false,
        aoDuvidaRespondida: () => {
          marcarDuvidaRespondidaLocal(d.id);
          v.render();
        },
        aoMudar: () => v.render(),
      });
      sincronizarChavesNaDuvida(art, d, {
        sessaoId: sid,
        aoChaveGuardada: (nome) => {
          const inp = art.querySelector('.duv-acoes input.campo');
          if (inp && !inp.value.trim()) {
            inp.value = `Chave <${nome}> guardada no cofre.`;
            rascunhosDuvida.set(String(d.id), inp.value);
          }
        },
        aoMudar: () => v.render(),
      });
    }
  }
  for (const art of v.corpo.querySelectorAll('article.permissao.duvida[data-duvida-n3a]')) {
    const did = art.getAttribute('data-duvida-n3a');
    const dBase = duvN3a.find((x) => x && String(x.id) === String(did)) || null;
    if (dBase) {
      const dAlt = duvOrq.find((x) => x && String(x.id) === String(did)) || null;
      const d = mesclarPermissoesDuvida(dBase, dAlt);
      const sid = resolverSessaoDaDuvida(d);
      aplicarIdentidadeNoCartao(art, {
        sessaoId: sid,
        conversaId: d.conversa_id || d.conversaId || 0,
        funcionario: d.funcionario || '',
        agente: d.agente || '',
      });
      sincronizarPermissoesNaDuvida(art, d, {
        sessaoId: sid,
        enviosPendentes: envPendentes,
        preferirV1: true,
        lerTextoLivre: () => {
          const inp = art.querySelector('.duv-acoes input.campo');
          return inp ? inp.value : '';
        },
        aoDuvidaRespondida: () => {
          marcarDuvidaRespondidaLocal(d.id);
          v.render();
        },
        aoMudar: () => v.render(),
      });
      sincronizarAcoesNaDuvida(art, d, {
        preferirV1: true,
        aoDuvidaRespondida: () => {
          marcarDuvidaRespondidaLocal(d.id);
          v.render();
        },
        aoMudar: () => v.render(),
      });
      sincronizarChavesNaDuvida(art, d, {
        sessaoId: sid,
        aoChaveGuardada: (nome) => {
          const inp = art.querySelector('.duv-acoes input.campo');
          if (inp && !inp.value.trim()) {
            inp.value = `Chave <${nome}> guardada no cofre.`;
            rascunhosDuvida.set(`n3a:${txt(d.id)}`, inp.value);
          }
        },
        aoMudar: () => v.render(),
      });
    }
  }
  for (const art of v.corpo.querySelectorAll('article.porti-parada[data-sessao]')) {
    const sessaoId = art.getAttribute('data-sessao') || '';
    if (sessaoId) aplicarIdentidadeNoCartao(art, { sessaoId });
  }
}

/**
 * M1-WIRE-2a (CM-25.3): o que está na tela visível vira leitura (dúvida, entrega, permissão), uma vez
 * por item, com o cursor global de agora; assim os outros aparelhos tiram o aviso. Só pessoa marca.
 */
export function marcarVistos(v) {
  const cursor = estado.cursorGlobal;
  if (!souPessoa() || !vistaVisivel(v.raiz) || !/^g1:\d+$/.test(cursor || '')) return 0;
  const st = v.n3a;
  const sub = v.subvista;
  const itens = [];
  if (sub === 'duvidas' || sub === 'tudo') for (const d of duvidasVisiveis(st)) itens.push(['duvida', d.id]);
  if (sub === 'envios' || sub === 'tudo') for (const e of st.dados.envios.filter(pendenteEnvio)) itens.push(['entrega', e.id]);
  if (sub === 'permissoes' || sub === 'tudo') for (const el of v.corpo.querySelectorAll('[data-pedido]')) itens.push(['permissao', el.getAttribute('data-pedido')]);
  if (sub === 'permissoes') {
    const pe = coletarPermissoesPorTi(v);
    for (const d of pe.duvidasOrq) itens.push(['duvida', d.id]);
    for (const d of pe.duvidasN3a) itens.push(['duvida', d.id]);
    for (const e of pe.enviosSsh) itens.push(['entrega', e.id]);
  }
  const fila = [];
  const vistosLote = new Set();
  for (const [tipo, id] of itens) {
    if (id === null || id === undefined) continue;
    const chave = `${tipo}:${id}`;
    if (vistosLote.has(chave)) continue;
    vistosLote.add(chave);
    fila.push([tipo, String(id)]);
  }
  if (!fila.length) return 0;
  let pos = 0;
  const correr = async () => {
    while (pos < fila.length) {
      const [tipo, id] = fila[pos++];
      try { await marcarLeitura(tipo, id, cursor, { soUmaVez: true }); } catch { /* segue */ }
    }
  };
  const paralelo = Math.min(3, fila.length);
  for (let i = 0; i < paralelo; i++) correr();
  return fila.length;
}

/** Seção do núcleo vai depois do que a base desenhou; o estado vazio da base sai se houver itens. */
function anexarSecao(v, secao) {
  if (!secao) return;
  const temItens = secao.querySelector && secao.querySelector('.porti-item');
  if (temItens) {
    for (const vazio of [...v.corpo.querySelectorAll('.estado-vazio'), ...v.corpo.querySelectorAll('.vazio')]) vazio.remove();
  } else if (v.corpo.querySelector('.porti-item') || v.corpo.querySelector('.estado-vazio') || v.corpo.querySelector('.vazio')) {
    // a base já mostra algo (itens ou vazio): a seção do núcleo só entra se tiver o que mostrar ou estado próprio
    if (!secao.hasAttribute('data-estado-n3a')) return;
  }
  v.corpo.append(secao);
}

/** Mescla `permissoes_vinculadas` e `acoes_subidas` caso uma das fontes (`/api/orq/estado` ou `/api/v1/por-ti/duvidas`) tenha chegado antes. */
function mesclarPermissoesDuvida(d, fallback) {
  if (!d || typeof d !== 'object') return d;
  if (!fallback || typeof fallback !== 'object') return d;
  let out = d;
  const temPerms = Array.isArray(d.permissoes_vinculadas) && d.permissoes_vinculadas.length > 0;
  if (!temPerms && Array.isArray(fallback.permissoes_vinculadas) && fallback.permissoes_vinculadas.length > 0) {
    out = { ...out, permissoes_vinculadas: fallback.permissoes_vinculadas };
  }
  const temAcoes = Array.isArray(d.acoes_subidas) && d.acoes_subidas.length > 0;
  if (!temAcoes && Array.isArray(fallback.acoes_subidas) && fallback.acoes_subidas.length > 0) {
    out = { ...out, acoes_subidas: fallback.acoes_subidas };
  }
  return out;
}

/**
 * Reúne permissões pendentes do núcleo/Orquestrador para Por ti › Permissões:
 * 1) dúvidas abertas (orq + v1, deduplicadas por id) que carregam permissões pendentes/reautorizáveis,
 * 2) pedidos S-24 (`servidor_ssh`) pendentes em Envios que não estão cobertos por nenhuma dessas dúvidas.
 */
export function coletarPermissoesPorTi(v) {
  const st = v && v.n3a;
  const envPendentes = st && st.dados && Array.isArray(st.dados.envios)
    ? st.dados.envios.filter(pendenteEnvio)
    : [];
  const permissoesAcp = [...estado.permissoes.values()];
  const duvOrqAbertas = (Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : [])
    .filter((d) => d && duvidaAberta(d) && !duvidasDescartadas.has(String(d.id)));
  const duvN3aAbertas = duvidasVisiveis(st);
  const porIdN3a = new Map(duvN3aAbertas.map((d) => [String(d.id), d]));

  const idsDuvidaVistos = new Set();
  const idsPermCobertos = new Set();
  const duvidasOrq = [];
  const duvidasN3a = [];

  for (const dBase of duvOrqAbertas) {
    const idStr = String(dBase.id);
    idsDuvidaVistos.add(idStr);
    const d = mesclarPermissoesDuvida(dBase, porIdN3a.get(idStr));
    const perms = coletarPermissoesDaDuvida(d, {
      sessaoId: resolverSessaoDaDuvida(d),
      enviosPendentes: envPendentes,
      permissoesAcp,
    });
    if (perms.some(permissaoPendente)) {
      duvidasOrq.push(dBase);
      for (const p of perms) idsPermCobertos.add(String(p.id));
    }
  }

  for (const d of duvN3aAbertas) {
    const idStr = String(d.id);
    if (idsDuvidaVistos.has(idStr)) continue;
    idsDuvidaVistos.add(idStr);
    const perms = coletarPermissoesDaDuvida(d, {
      sessaoId: resolverSessaoDaDuvida(d),
      enviosPendentes: envPendentes,
      permissoesAcp,
    });
    if (perms.some(permissaoPendente)) {
      duvidasN3a.push(d);
      for (const p of perms) idsPermCobertos.add(String(p.id));
    }
  }

  const enviosSsh = envPendentes.filter(
    (e) => e && e.canal === 'servidor_ssh' && !idsPermCobertos.has(String(e.id)),
  );
  return {
    duvidasOrq,
    duvidasN3a,
    enviosSsh,
    total: duvidasOrq.length + duvidasN3a.length + enviosSsh.length,
  };
}

function secaoPermissoesNucleo(v) {
  const pe = coletarPermissoesPorTi(v);
  if (!pe.total) return null;
  const itens = [];
  for (const d of pe.duvidasOrq) {
    if (typeof v.cartaoDuvida === 'function') itens.push(v.cartaoDuvida(d));
  }
  for (const d of pe.duvidasN3a) {
    itens.push(h('li.porti-item', cartaoDuvida(v, d)));
  }
  for (const e of pe.enviosSsh) {
    itens.push(h('li.porti-item', cartaoEnvio(v, e)));
  }
  if (!itens.length) return null;
  const faixaSsh = criarFaixaLimparSsh(v, pe.enviosSsh);
  return h('section.n3a-porti-sec', {
    'aria-label': 'Permissões pendentes em dúvidas e servidores',
    'data-secao-porti': 'permissoes',
  }, faixaSsh, h('ul.lista', itens));
}

/**
 * Reúne itens que estão "Esperando teu ok" em Por ti › Tudo:
 * entregas `pronta`/`falhou` de `estado.orqEstado.entregas` + sessões com `orqEsperandoOk(s.orq)`
 * (respeitando `esperando_ok: false` explícito), deduplicadas contra envios pendentes de `/api/v1/por-ti/envios`.
 */
export function coletarEsperandoOk({
  orqEstado = estado.orqEstado,
  sessoes = [...estado.sessoes.values()],
  enviosPendentes = [],
} = {}) {
  const envIds = new Set();
  const envSessoes = new Set();
  for (const ev of Array.isArray(enviosPendentes) ? enviosPendentes : []) {
    if (!ev || typeof ev !== 'object') continue;
    if (ev.id !== undefined && ev.id !== null && String(ev.id) !== '') envIds.add(String(ev.id));
    if (ev.entrega_id !== undefined && ev.entrega_id !== null && String(ev.entrega_id) !== '') envIds.add(String(ev.entrega_id));
    if (ev.sessao) envSessoes.add(String(ev.sessao));
    if (ev.conversa_id !== undefined && ev.conversa_id !== null && String(ev.conversa_id) !== '') envSessoes.add(String(ev.conversa_id));
  }

  const listaSessoes = Array.isArray(sessoes) ? sessoes.filter(Boolean) : [];
  const entregas = orqEstado && Array.isArray(orqEstado.entregas) ? orqEstado.entregas : [];
  const itens = [];
  const sessoesIncluidas = new Set();

  for (const e of entregas) {
    if (!e || (e.estado !== 'pronta' && e.estado !== 'falhou')) continue;
    const eid = e.id !== undefined && e.id !== null ? String(e.id) : '';
    const eCid = e.conversa_id !== undefined && e.conversa_id !== null ? String(e.conversa_id) : '';
    if (eid && envIds.has(eid)) continue;
    if (e.sessao && envSessoes.has(String(e.sessao))) continue;
    if (eCid && envSessoes.has(eCid)) continue;

    const sesMatch = listaSessoes.find((s) => entregaLigaSessao(e, s)) || null;
    const sid = sesMatch ? sesMatch.sessao : (e.sessao ? String(e.sessao) : '');
    if (sid && envSessoes.has(sid)) continue;
    if (sid) sessoesIncluidas.add(sid);

    const falhou = e.estado === 'falhou';
    itens.push({
      tipo: 'entrega',
      chave: `ent:${eid || sid || itens.length}`,
      entrega: e,
      sessao: sid,
      tom: falhou ? 'erro' : 'vez',
      selo: falhou ? 'Falhou ao subir' : 'Pronta para subir',
      titulo: txt(e.produto || e.repo || (eid ? `Entrega #${eid}` : 'Entrega')),
      detalhe: txt(e.muda || e.resultado || e.branch),
      agente: sesMatch ? txt(sesMatch.agente) : '',
      quando: e.atualizado_em || e.criado_em || null,
    });
  }

  for (const s of listaSessoes) {
    const o = s.orq && typeof s.orq === 'object' ? s.orq : null;
    if (!o || !orqEsperandoOk(o)) continue;
    const sid = String(s.sessao || '');
    if (!sid || sessoesIncluidas.has(sid)) continue;
    if (envSessoes.has(sid)) continue;
    if (o.conversa_id !== undefined && o.conversa_id !== null && envSessoes.has(String(o.conversa_id))) continue;
    sessoesIncluidas.add(sid);

    const motivo = motivoEsperaSessao(s, orqEstado);
    const maeTit = txt(o.mae_titulo).trim();
    const esperaTxt = txt(o.espera).trim();
    const entsVinc = motivo === 'subir' ? entregasParaAprovarSessao(s, orqEstado) : [];
    const detalhe = maeTit && esperaTxt
      ? `Conversa filha de ${maeTit} · ${esperaTxt}`
      : (esperaTxt || (maeTit ? `Conversa filha de ${maeTit}` : ''));
    itens.push({
      tipo: 'sessao',
      chave: `ses:${sid}`,
      sessaoObj: s,
      sessao: sid,
      entrega: entsVinc[0] || null,
      motivo,
      espera: esperaTxt,
      tom: 'vez',
      selo: rotuloEsperandoOk(motivo),
      titulo: txt(s.titulo) || sid,
      detalhe,
      agente: txt(s.agente),
      quando: s.ultima_atividade || null,
    });
  }

  return itens;
}

function secaoEsperandoOk(v) {
  const itens = coletarEsperandoOk({
    orqEstado: estado.orqEstado,
    sessoes: [...estado.sessoes.values()],
    enviosPendentes: v.n3a.dados.envios.filter(pendenteEnvio),
  }).filter((it) => !okConcluidos.has(it.chave));
  if (!itens.length) return null;
  const podeAprovarSub = podeAprovarSubidaOk();
  return h('section.n3a-porti-sec.n3a-ok-sec', { 'aria-label': 'Esperando teu ok', 'data-secao-porti': 'esperando-ok' },
    h('h2', 'Esperando teu ok'),
    h('ul.lista', itens.map((it) => {
      const acoes = [];
      const ehSubir = it.tipo === 'entrega' || it.motivo === 'subir';
      const temAprovarSub = ehSubir && podeAprovarSub && (Boolean(it.entrega) || Boolean(it.sessao));
      if (temAprovarSub) {
        acoes.push(botao('Aprovar subida', {
          classe: 'primario pequeno',
          'data-acao': 'ok-aprovar-subida',
        }, async () => {
          const ok = await aprovarSubidaOk({
            sessaoObj: it.sessaoObj || (it.sessao ? estado.sessoes.get(it.sessao) : null),
            sessao: it.sessao || '',
            entrega: it.entrega || null,
            titulo: it.titulo,
            espera: it.espera || it.detalhe || '',
          });
          if (ok) {
            okConcluidos.add(it.chave);
            v.render();
            emitir('contador');
          }
        }));
      }
      if (it.sessao) {
        acoes.push(botao('Abrir conversa', {
          classe: temAprovarSub ? 'pequeno' : 'primario pequeno',
          'data-acao': 'ok-abrir-conversa',
          'data-abrir-sessao': it.sessao,
        }, (e) => emitir('abrir-sessao', { sessao: it.sessao, origem: e.currentTarget })));
      }
      if (ehSubir) {
        acoes.push(botao('Ver em Subir', {
          classe: (temAprovarSub || it.sessao) ? 'fantasma pequeno' : 'primario pequeno',
          'data-acao': 'ok-ver-subir',
        }, () => emitir('navegar', { vista: 'subir' })));
      }
      const urlConcluir = resolverUrlConcluirOk(it);
      if (urlConcluir) {
        acoes.push(botao('Concluir', {
          classe: 'fantasma pequeno',
          'data-acao': 'ok-concluir',
        }, () => concluirEsperandoOk(v, it, urlConcluir)));
      }
      const identOk = resolverIdentidadeConversa(it.sessaoObj || (it.sessao ? estado.sessoes.get(it.sessao) : null), {
        sessaoId: it.sessao || '',
        conversaId: (it.entrega && it.entrega.conversa_id) || 0,
        agente: it.agente || '',
      });
      const colabsOk = resolverColaboradores(it.sessaoObj || (it.sessao ? estado.sessoes.get(it.sessao) : null), {
        sessaoId: identOk.sessaoId || it.sessao || '',
        conversaId: identOk.conversaId || 0,
      });
      const faixaColabsOk = criarFaixaColaboradores(colabsOk, {
        aoAbrir: (sid, origem) => emitir('abrir-sessao', { sessao: sid, origem }),
      });
      return h('li.porti-item',
        h('article.cartao.n3a-ok-card', { 'data-tom': it.tom, 'data-esperando-ok-item': it.chave },
          h('div.n3a-ok-cab',
            h(`span.selo.${it.tom}`, it.selo),
            criarSeloAgenteIdent(identOk) || (it.agente ? h('span.agente-nome', `@${it.agente}`) : null),
            criarBotaoCopiarId(identOk, { compacto: true }),
            it.quando ? h('span.apoio', tempoRelativo(it.quando)) : null,
          ),
          faixaColabsOk ? h('div.n3a-porti-colabs', faixaColabsOk) : null,
          revelado('strong.n3a-ok-tit', it.titulo),
          it.detalhe ? revelado('p.n3a-ok-det', it.detalhe.slice(0, 400)) : null,
          acoes.length ? h('div.n3a-ok-acoes', acoes) : null,
        ));
    })),
  );
}

function secaoEntregaveis(v, compacta = false) {
  const itens = coletarEntregaveis({
    orqEstado: estado.orqEstado,
    sessoes: [...estado.sessoes.values()],
  });
  if (!itens.length) {
    if (compacta) return null;
    return h('div.estado-vazio', { 'data-vazio': 'n3a-entregaveis' },
      h('h2', 'Nenhum entregável para conferir'),
      h('p', 'Resumos e respostas de sessões concluídas sem subida aparecem aqui até você marcar como conferido.'));
  }
  const cab = h('div.n3a-ent-topo',
    h('h2', compacta ? 'Entregáveis para conferir' : 'Entregáveis'),
    itens.length >= 2
      ? botao(`Conferir todos (${itens.length})`, {
        classe: 'fantasma pequeno',
        'data-acao': 'ent-conferir-todos',
      }, () => marcarTodosEntregaveisConferidos(v, itens))
      : null);
  return h('section.n3a-porti-sec.n3a-ent-sec', {
    'aria-label': 'Entregáveis para conferir',
    'data-secao-porti': 'entregaveis',
  },
  cab,
  h('ul.lista', itens.map((it) => {
    const ident = resolverIdentidadeConversa(it.sessaoObj || (it.sessao ? estado.sessoes.get(it.sessao) : null), {
      sessaoId: it.sessao || '',
      conversaId: it.id,
      agente: it.agente || '',
    });
    const colabs = resolverColaboradores(it.sessaoObj || (it.sessao ? estado.sessoes.get(it.sessao) : null), {
      sessaoId: ident.sessaoId || it.sessao || '',
      conversaId: ident.conversaId || it.id,
    });
    const faixaColabs = criarFaixaColaboradores(colabs, {
      aoAbrir: (sid, origem) => emitir('abrir-sessao', { sessao: sid, origem }),
    });
    const corpo = h('div.n3a-ent-corpo');
    renderizarTextoDuvida(corpo, it.resumo);
    const acoes = [];
    if (it.sessao) {
      acoes.push(botao('Abrir chat', {
        classe: 'primario pequeno',
        icone: 'conversas',
        'data-acao': 'ent-abrir-chat',
        'data-abrir-sessao': it.sessao,
      }, (e) => emitir('abrir-sessao', { sessao: it.sessao, origem: e.currentTarget })));
    }
    acoes.push(botao('Conferido', {
      classe: it.sessao ? 'pequeno' : 'primario pequeno',
      'data-acao': 'ent-conferido',
    }, () => marcarEntregavelConferido(v, it)));
    const hora = formatarHoraAviso(it.quando);
    return h('li.porti-item',
      h('article.cartao.n3a-ent-card', { 'data-entregavel-conversa': String(it.id) },
        h('div.n3a-ent-cab',
          h('span.selo.ok', 'Entregável'),
          criarSeloAgenteIdent(ident) || (it.agente ? h('span.agente-nome', `@${it.agente}`) : null),
          criarBotaoCopiarId(ident, { compacto: true }),
          it.area ? h('span.n3a-ent-area.apoio', it.area) : null,
          hora ? h('span.apoio', hora) : null,
        ),
        faixaColabs ? h('div.n3a-porti-colabs', faixaColabs) : null,
        revelado('strong.n3a-ent-tit', it.titulo),
        corpo,
        h('div.n3a-ent-acoes', acoes),
      ));
  })));
}

/** Não lidos da pessoa segundo o servidor (`contadores.nao_lidos_total`); null quando não veio contador. */
export function totalNaoLidosServidor(st) {
  const c = st && st.avisosContadores;
  const bruto = c && typeof c === 'object' ? c.nao_lidos_total : undefined;
  if (bruto === null || bruto === undefined || bruto === '' || typeof bruto === 'boolean') return null;
  const n = Number(bruto);
  return Number.isFinite(n) ? Math.max(0, n) : null;
}

/** Contagens do núcleo (dúvidas, avisos não lidos, envios, entregáveis e "esperando teu ok"), sem mexer na tela. */
function contarNucleo(v) {
  const st = v.n3a;
  const nDuv = duvidasVisiveis(st).length;
  const totalServidor = totalNaoLidosServidor(st);
  const nAv = totalServidor === null
    ? st.dados.avisos.filter((a) => a && !a.lido && !a.lido_em).length
    : totalServidor;
  const envPendentes = st.dados.envios.filter(pendenteEnvio);
  const nEnv = envPendentes.length + rotinasPendentesAprovacao(st).length;
  const nEnt = coletarEntregaveis({
    orqEstado: estado.orqEstado,
    sessoes: [...estado.sessoes.values()],
  }).length;
  const nOk = coletarEsperandoOk({
    orqEstado: estado.orqEstado,
    sessoes: [...estado.sessoes.values()],
    enviosPendentes: envPendentes,
  }).filter((it) => !okConcluidos.has(it.chave)).length;
  const nPerm = coletarPermissoesPorTi(v).total;
  return { nDuv, nAv, nEnv, nEnt, nOk, nPerm, totalServidor };
}

/** Selo do menu e sino: seguem ao vivo mesmo com a lista do Por ti parada. */
function publicarContagens(v, { nDuv, nAv, nEnv, nEnt, nOk, totalServidor }) {
  const st = v.n3a;
  // Sino (n3a-lembrete.js, contarAvisosSinoUnificado): com o total do servidor vai só o número, que é da
  // pessoa; a lista carregada depende do filtro escolhido e das páginas já trazidas (dava 50 no sino com
  // 56 não lidos, ou 3 em "Precisa de ti"). Sem contador, a lista segue indo para a contagem com dedupe.
  estado.n3aPorTiAvisos = totalServidor === null ? st.dados.avisos : null;
  const assinCont = `${nDuv}|${nAv}|${nEnv}|${nEnt}|${nOk}`;
  if (assinCont !== st.assinContAnterior) {
    st.assinContAnterior = assinCont;
    estado.n3aPorTi = { duvidas: nDuv, avisos: nAv, envios: nEnv, entregaveis: nEnt, esperandoOk: nOk };
    emitir('contador');
  }
}

function contadores(v) {
  const n = contarNucleo(v);
  const somar = (id, x) => {
    const a = v.abas.get(id);
    if (!a) return;
    if (id === 'envios' || id === 'entregaveis') a.cont.textContent = String(x);
    else a.cont.textContent = String((Number(a.cont.textContent) || 0) + x);
  };
  somar('permissoes', n.nPerm);
  somar('duvidas', n.nDuv);
  somar('avisos', n.nAv);
  somar('envios', n.nEnv);
  somar('entregaveis', n.nEnt);
  somar('tudo', n.nDuv + n.nEnv + n.nEnt + n.nOk + contarPrecisaAcao(estado.orqEstado));
  publicarContagens(v, n);
}

const pendenteEnvio = (e) => e && (!e.situacao || e.situacao === 'pendente');
const rotinasDecididasLocal = new Map();

function assinaturaRotina(r) {
  return `${txt(r && r.hash_revisao)}|${r && r.atualizado_em != null ? String(r.atualizado_em) : ''}`;
}

export function rotinaPendenteAprovacao(r) {
  if (!r || typeof r !== 'object' || !r.id) return false;
  const idStr = String(r.id);
  if (rotinasDecididasLocal.has(idStr) && rotinasDecididasLocal.get(idStr) === assinaturaRotina(r)) return false;
  const sit = txt(r.situacao || r.estado).toLowerCase();
  if (sit === 'pendente') return true;
  if (r.pendente === true || r.aprovada === false || r.aguardando_aprovacao === true) return true;
  if (r.proposta && typeof r.proposta === 'object') return true;
  if (Array.isArray(r.pendencias) && r.pendencias.length > 0) return true;
  return false;
}

export function rotinasPendentesAprovacao(st = null) {
  const porId = new Map();
  const doNucleo = st && st.dados && Array.isArray(st.dados.rotinas) ? st.dados.rotinas : [];
  for (const r of doNucleo) {
    if (r && r.id != null) porId.set(String(r.id), r);
  }
  const doOrq = estado.orqEstado && Array.isArray(estado.orqEstado.rotinas_so) ? estado.orqEstado.rotinas_so : [];
  for (const r of doOrq) {
    if (r && r.id != null && !porId.has(String(r.id))) porId.set(String(r.id), r);
  }
  return [...porId.values()].filter(rotinaPendenteAprovacao);
}

function resolverDonoRotina(r) {
  const direto = txt(r.funcionario_slug || r.agente).replace(/^@/, '');
  if (direto) return direto;
  const fid = Number(r.funcionario_id);
  if (Number.isFinite(fid) && fid > 0 && estado.orqEstado && Array.isArray(estado.orqEstado.funcionarios)) {
    const f = estado.orqEstado.funcionarios.find((x) => x && Number(x.id) === fid);
    if (f) return txt(f.slug || f.nome).replace(/^@/, '');
  }
  return '';
}

function cartaoRotinaPendente(v, r) {
  const prop = r.proposta && typeof r.proposta === 'object' ? r.proposta : null;
  const tipoProp = txt(prop && prop.tipo).toLowerCase();
  const camposProp = prop && prop.campos && typeof prop.campos === 'object' ? prop.campos : null;
  const nome = txt((camposProp && camposProp.nome) || r.nome || r.slug || `Rotina #${r.id}`);
  const slug = txt(r.slug);
  const modo = txt((camposProp && camposProp.modo) || r.modo);
  const grupo = txt((camposProp && camposProp.grupo) || r.grupo);
  const cron = txt((camposProp && camposProp.cron) || r.cron || r.quando);
  const legendaCron = txt(r.legenda_cron);
  const tetoMin = Number((camposProp && (camposProp.tetoMin ?? camposProp.teto_min)) ?? r.teto_min);
  const dono = resolverDonoRotina(r);
  const modelo = txt((camposProp && camposProp.modelo) || r.modelo);
  const esforco = txt((camposProp && camposProp.esforco) || r.esforco);
  const notaProp = txt(prop && prop.nota);
  const resumo = txt((camposProp && camposProp.descricao) || r.descricao || r.ultimo_resumo || '');
  const mudancas = Array.isArray(r.mudancas) ? r.mudancas.filter(Boolean) : [];
  const pend = Array.isArray(r.pendencias) ? r.pendencias.filter(Boolean) : [];
  const comando = txt((camposProp && camposProp.comando) || r.comando);
  const gateCmd = txt((camposProp && (camposProp.gateCmd ?? camposProp.gate_cmd)) || r.gate_cmd);
  const prompt = txt((camposProp && camposProp.prompt) || r.prompt);
  const cwd = txt((camposProp && camposProp.cwd) || r.cwd);
  const cidRaw = (prop && (prop.conversaId ?? prop.conversa_id)) ?? r.conversa_id;
  const conversaId = Number(cidRaw);
  const erro = h('p.alerta', { role: 'alert', hidden: true });
  let ocupado = false;

  const seloTipo = tipoProp === 'criar'
    ? 'Nova rotina'
    : tipoProp === 'atualizar'
      ? 'Alteração proposta'
      : 'Rotina pendente';

  const podeEscreverItem = souPessoa() && podeEscrever() && r.pode_escrever !== false;
  const podeAprovar = podeEscreverItem && r.pode_responder !== false;
  const podeRecusar = podeEscreverItem && r.pode_recusar !== false;

  const cas = () => {
    const c = {};
    if (typeof r.hash_revisao === 'string' && r.hash_revisao) c.hash_revisao = r.hash_revisao;
    if (r.atualizado_em != null && Number.isFinite(Number(r.atualizado_em))) {
      c.esperado_atualizado_em = Number(r.atualizado_em);
    }
    return c;
  };

  const decidir = async (aprovar) => {
    if (ocupado) return;
    if (aprovar ? !podeAprovar : !podeRecusar) {
      erro.textContent = aprovar && r.exige_admin
        ? 'Aprovar rotina com script ou comando exige perfil de administrador.'
        : 'Só uma pessoa autorizada pode aprovar ou recusar rotinas.';
      erro.hidden = false;
      return;
    }
    ocupado = true;
    erro.hidden = true;
    if (btAprovar) btAprovar.disabled = true;
    if (btRecusar) btRecusar.disabled = true;
    try {
      const rota = aprovar
        ? `/api/orq/rotinas-so/${enc(r.id)}/aprovar`
        : `/api/orq/rotinas-so/${enc(r.id)}/recusar`;
      const corpo = aprovar ? { ligar: true, ...cas() } : cas();
      await chamar(rota, { metodo: 'POST', corpo, chave: novaChave() });
      const idStr = String(r.id);
      rotinasDecididasLocal.set(idStr, assinaturaRotina(r));
      r.situacao = aprovar ? 'ativa' : 'recusada';
      r.ligada = aprovar;
      r.pendente = false;
      r.proposta = null;
      r.pendencias = [];
      if (v.n3a && v.n3a.dados && Array.isArray(v.n3a.dados.rotinas)) {
        v.n3a.dados.rotinas = v.n3a.dados.rotinas.filter((x) => !x || String(x.id) !== idStr);
        if (v.n3a.rotinasTotalPendentes > 0) v.n3a.rotinasTotalPendentes -= 1;
      }
      avisar(aprovar ? `Rotina "${nome}" aprovada e ligada.` : `Rotina "${nome}" recusada.`);
      emitir('orq-estado');
      emitir('n3a-porti');
      emitir('contador');
      v.render();
    } catch (e) {
      const msg = mensagemAmigavel(e);
      erro.textContent = msg;
      erro.hidden = false;
      avisar(msg, true);
      if (e && e.status === 409) carregar(v, true);
      if (btAprovar) btAprovar.disabled = false;
      if (btRecusar) btRecusar.disabled = false;
    } finally {
      ocupado = false;
    }
  };

  const btAprovar = podeAprovar ? botao('Aprovar rotina', {
    classe: 'primario pequeno',
    'data-acao': 'porti-aprovar-rotina',
    'data-rotina-id': String(r.id),
  }, () => decidir(true)) : null;
  const btRecusar = podeRecusar ? botao('Recusar', {
    classe: 'perigo pequeno',
    'data-acao': 'porti-recusar-rotina',
    'data-rotina-id': String(r.id),
  }, () => decidir(false)) : null;
  const btChat = Number.isFinite(conversaId) && conversaId > 0
    ? criarBotaoAbrirChat(resolverSessaoPorConversaId(conversaId) || String(conversaId))
    : null;
  const btAgenda = botao('Ver na Agenda', {
    classe: 'pequeno n3a-rotina-bt-sec',
    'data-acao': 'porti-rotina-agenda',
  }, () => emitir('navegar', { vista: 'agenda', subvista: modo === 'script' ? 'scripts' : 'rotinas' }));

  const modoRotulo = modo.toLowerCase() === 'agente'
    ? 'Agente'
    : modo.toLowerCase() === 'script'
      ? 'Script'
      : modo;

  const metaItens = [];
  if (slug && slug !== nome) metaItens.push(h('span.n3a-rotina-meta-item', h('code.mono.n3a-rotina-slug', slug)));
  const quandoTxt = legendaCron || cron;
  if (quandoTxt) {
    metaItens.push(h('span.n3a-rotina-meta-item', cron && legendaCron ? { title: `Cron: ${cron}` } : null, quandoTxt));
  }
  if (dono) metaItens.push(h('span.n3a-rotina-meta-item.n3a-rotina-dono', `@${dono}`));
  if (grupo) metaItens.push(h('span.n3a-rotina-meta-item', revelado('span', grupo)));
  if (Number.isFinite(tetoMin) && tetoMin > 0) metaItens.push(h('span.n3a-rotina-meta-item', `teto ${tetoMin} min`));
  if (modelo) metaItens.push(h('span.n3a-rotina-meta-item.mono', esforco ? `${modelo} · ${esforco}` : modelo));

  const rotuloPendencia = (item) => {
    const k = txt(item).toLowerCase();
    if (k === 'execucao') return 'execução';
    if (k === 'proposta:criar') return 'nova proposta';
    if (k === 'proposta:atualizar') return 'alteração';
    return txt(item);
  };
  const pendVisiveis = pend
    .filter((item) => {
      const k = txt(item).toLowerCase();
      if (tipoProp === 'criar' && k === 'proposta:criar') return false;
      if (tipoProp === 'atualizar' && k === 'proposta:atualizar') return false;
      return true;
    })
    .map(rotuloPendencia);

  const linhasDet = [];
  if (cron) linhasDet.push(h('div.n3a-rotina-det-linha', h('span.n3a-rotina-det-rot', 'Cron'), h('code.mono', cron)));
  if (cwd) linhasDet.push(h('div.n3a-rotina-det-linha', h('span.n3a-rotina-det-rot', 'Pasta'), revelado('code.mono', cwd)));
  if (comando) linhasDet.push(h('div.n3a-rotina-det-linha', h('span.n3a-rotina-det-rot', 'Comando'), revelado('code.mono', comando)));
  if (gateCmd) linhasDet.push(h('div.n3a-rotina-det-linha', h('span.n3a-rotina-det-rot', 'Gate'), revelado('code.mono', gateCmd)));
  if (prompt) {
    const pre = h('pre.n3a-rotina-pre');
    revelarEm(pre, prompt.length > 4000 ? `${prompt.slice(0, 3999)}…` : prompt);
    linhasDet.push(h('div.n3a-rotina-det-bloco', h('span.n3a-rotina-det-rot', 'Prompt'), pre));
  }
  const detalhes = linhasDet.length
    ? h('details.n3a-rotina-det', h('summary', 'Detalhes técnicos'), h('div.n3a-rotina-det-corpo', linhasDet))
    : null;

  const notaAdmin = podeEscreverItem && !podeAprovar && r.exige_admin
    ? h('p.n3a-rotina-admin-nota', 'Aprovar rotina com script ou comando exige perfil de administrador.')
    : null;

  const acoesPrim = [btAprovar, btRecusar].filter(Boolean);
  const acoesSec = [btChat, btAgenda].filter(Boolean);

  return h('article.cartao.n3a-envio.n3a-rotina-card', {
    'data-rotina-pendente': String(r.id),
    'data-rotina-slug': slug,
  },
    h('div.perm-cab.n3a-rotina-cab',
      h('div.n3a-rotina-cab-id',
        revelado('h3.perm-titulo.n3a-rotina-titulo', nome),
        metaItens.length ? h('div.n3a-rotina-meta', metaItens) : null),
      h('div.n3a-rotina-selos',
        h('span.selo.vez', seloTipo),
        modoRotulo ? h('span.selo.n3a-rotina-modo', modoRotulo) : null)),
    notaProp ? revelado('p.n3a-rotina-nota', notaProp) : null,
    resumo && resumo !== notaProp
      ? revelado(notaProp ? 'p.perm-desc.n3a-rotina-desc.secundaria' : 'p.perm-desc.n3a-rotina-desc', resumo)
      : null,
    mudancas.length
      ? h('div.n3a-rotina-tags.n3a-rotina-mudancas',
        h('span.n3a-rotina-tags-rot', 'Alterações: '),
        revelado('span.n3a-rotina-mudancas-val', mudancas.join(' · ')))
      : null,
    pendVisiveis.length
      ? h('div.n3a-rotina-tags.n3a-rotina-pend',
        h('span.n3a-rotina-tags-rot', 'Requer aprovação:'),
        ...pendVisiveis.map((item) => h('span.n3a-rotina-pend-tag', item)))
      : null,
    detalhes,
    notaAdmin,
    h('div.acoes.n3a-rotina-acoes',
      acoesPrim.length ? h('div.n3a-rotina-acoes-prim', acoesPrim) : null,
      acoesSec.length ? h('div.n3a-rotina-acoes-sec', acoesSec) : null),
    erro);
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

function normalizarListaAvisos(dados) {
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
      carregar(v, true);
    }
  }
}

/**
 * Busca as 3 listas do núcleo. Rota ausente (404/501) vira "ausente", sem erro na tela. O que chega só
 * redesenha a VistaPorTi aberta se ela não estiver parada (pararLista); `daPessoa` (o "Tentar novamente")
 * redesenha sempre, porque foi ela quem pediu.
 */
export async function carregar(v, forcar = false, { daPessoa = false } = {}) {
  const st = v.n3a;
  if (!st || (st.carregando && !forcar)) return st && st.carregando;
  st.em = Date.now();
  const area = estado.areaAtiva ? `?area=${enc(estado.areaAtiva)}` : '';
  const ger = estado.geracaoArea;
  for (const k of SUBS) if (st.situacao[k] === 'nunca') st.situacao[k] = 'carregando';
  st.carregando = Promise.all(SUBS.map(async (k) => {
    if (st.situacao[k] === 'ausente' && !forcar) return;
    if (k === 'avisos') {
      // página seguinte em voo: esta rodada não a atropela (a resposta dela seria descartada); roda quando ela fechar
      if (st.avisosMaisSeq) {
        st.avisosRecargaPendente = true;
        return;
      }
      const seq = ++seqAvisos;
      st.avisosSeq = seq;
      // recarrega o que a pessoa já tinha na tela (até o teto do servidor), não só a primeira página
      // a lista na tela pode ser de outro filtro (a troca ainda em voo): aí não se funde nem se mede por ela
      const filtroPedido = st.filtroAvisos;
      const mesmoFiltro = st.avisosFiltroLista === filtroPedido;
      const limite = mesmoFiltro ? Math.max(LIMITE_AVISOS, Math.min(MAX_LIMITE_AVISOS, st.dados.avisos.length)) : LIMITE_AVISOS;
      try {
        const { dados } = await chamar(urlAvisos({ filtro: st.filtroAvisos, limite }));
        if (ger !== estado.geracaoArea || st.avisosSeq !== seq) return;
        const recebidos = normalizarListaAvisos(dados);
        const fundida = fundirRecargaAvisos(mesmoFiltro ? st.dados.avisos : [], recebidos, dados.proximo_cursor, mesmoFiltro ? st.avisosCursor : null);
        st.avisosFiltroLista = filtroPedido;
        st.dados.avisos = fundida.avisos;
        st.avisosCursor = fundida.cursor;
        st.avisosContadores = contadoresDaLista(dados, filtroPedido, recebidos) || st.avisosContadores;
        st.situacao.avisos = 'ok';
      } catch (e) {
        if (ger !== estado.geracaoArea || st.avisosSeq !== seq) return;
        if (e instanceof ErroApi && (e.status === 404 || e.status === 501)) st.situacao.avisos = 'ausente';
        else if (!(e instanceof ErroApi && e.status === 401)) {
          st.situacao.avisos = 'erro';
          st.erro.avisos = e;
        }
      }
      return;
    }
    try {
      const { dados } = await chamar(`/api/v1/por-ti/${k}${area}`);
      if (ger !== estado.geracaoArea) return;
      st.dados[k] = Array.isArray(dados[k]) ? dados[k] : Array.isArray(dados.itens) ? dados.itens : [];
      if (k === 'envios') {
        st.dados.rotinas = Array.isArray(dados.rotinas) ? dados.rotinas : [];
        const tetoNum = dados.rotinas_teto == null ? null : Number(dados.rotinas_teto);
        st.rotinasTeto = tetoNum != null && Number.isFinite(tetoNum) && tetoNum > 0 ? tetoNum : null;
        st.rotinasTotalPendentes = Number.isFinite(Number(dados.rotinas_total_pendentes))
          ? Math.max(0, Number(dados.rotinas_total_pendentes))
          : st.dados.rotinas.length;
      }
      st.situacao[k] = 'ok';
    } catch (e) {
      if (e instanceof ErroApi && (e.status === 404 || e.status === 501)) st.situacao[k] = 'ausente';
      else if (!(e instanceof ErroApi && e.status === 401)) {
        st.situacao[k] = 'erro';
        st.erro[k] = e;
      }
    }
  })).finally(() => {
    st.carregando = null;
    // sempre pela render: a base zera os contadores e só então somamos os do núcleo (sem contar em dobro);
    // com a lista parada, a render não vem e os contadores do selo e do sino saem por notarParada
    if (daPessoa) v.render();
    else deFora(v);
  });
  return st.carregando;
}

function estadoCarga(v, k, vazioTit, vazioTxt) {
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
      h('div.acoes', botao('Tentar novamente', { classe: 'primario', 'data-acao': 'porti-repetir' }, () => carregar(v, true, { daPessoa: true }))));
  }
  if (s === 'ausente') return null;
  return vazioTit ? h('div.estado-vazio', { 'data-estado-n3a': 'vazio', 'data-vazio': `n3a-${k}` }, h('h2', vazioTit), h('p', vazioTxt)) : null;
}

// ---------------------------------------------------------------------------
// Dúvidas
// ---------------------------------------------------------------------------
function secaoDuvidas(v, compacta) {
  const st = v.n3a;
  const lista = duvidasVisiveis(st);
  if (!lista.length) return compacta ? null : estadoCarga(v, 'duvidas', '', '');
  return h('section.n3a-porti-sec', { 'aria-label': 'Dúvidas dos agentes (núcleo)' },
    h('ul.lista', lista.map((d) => h('li.porti-item', cartaoDuvida(v, d)))));
}

/** Botão padrão "Abrir chat" para o cabeçalho dos cartões de Por ti. */
function criarBotaoAbrirChat(sessaoId) {
  return botao('Abrir chat', {
    classe: 'fantasma pequeno',
    icone: 'conversas',
    'data-abrir-sessao': sessaoId,
  }, async (e) => {
    const origem = e.currentTarget;
    let alvo = String(sessaoId || '').trim();
    if (/^\d+$/.test(alvo)) {
      const resolvido = resolverSessaoPorConversaId(alvo);
      if (resolvido) {
        alvo = resolvido;
      } else if (typeof globalThis.fetch === 'function') {
        try {
          const area = estado.areaAtiva ? `?area=${enc(estado.areaAtiva)}` : '';
          const { dados } = await chamar(`/api/orq/estado${area}`);
          const sid = resolverSessaoPorConversaId(alvo, [...estado.sessoes.values()], dados);
          if (sid) alvo = sid;
        } catch { /* fallback abaixo */ }
      }
      if (/^\d+$/.test(alvo)) {
        avisar('A conversa desta dúvida ainda não tem sessão aberta.', true);
        return;
      }
    }
    emitir('abrir-sessao', { sessao: alvo, origem });
  });
}

/**
 * Mantém o botão "Abrir chat" sempre visível no cabeçalho `.perm-cab` (inclusive em cartões em cache).
 * Sem conversa (`sessaoId` vazio), `rotina` (`{ v, d, card }`) põe o "Abrir chat" da dúvida de rotina.
 */
function sincronizarBotaoAbrirChatNoCab(art, sessaoId, rotina = null) {
  if (!art || typeof art.querySelector !== 'function') return;
  const cab = art.querySelector('.perm-cab');
  if (!cab) return;
  let acoes = cab.querySelector('.perm-cab-acoes');
  if (!acoes) {
    const btOuvir = cab.querySelector('[data-acao="ouvir-duvida"]');
    acoes = h('div.perm-cab-acoes');
    if (btOuvir) {
      btOuvir.replaceWith(acoes);
      acoes.append(btOuvir);
    } else {
      cab.append(acoes);
    }
  }
  // o DOM dos testes só entende seletor simples: duas buscas
  const existente = acoes.querySelector('button[data-abrir-sessao]') || acoes.querySelector('button[data-abrir-chat-rotina]');
  let novo = null;
  if (sessaoId) {
    if (existente && existente.getAttribute('data-abrir-sessao') === sessaoId) return;
    novo = criarBotaoAbrirChat(sessaoId);
  } else if (rotina) {
    if (existente && existente.getAttribute('data-abrir-chat-rotina') === String(rotina.d.id)) return;
    novo = criarBotaoAbrirChatRotina(rotina.v, rotina.d, rotina.card);
  }
  if (!novo) {
    if (existente) existente.remove();
    return;
  }
  if (existente) existente.replaceWith(novo);
  else inserirAntes(acoes, novo, acoes.firstChild);
}

/**
 * Dúvida de rotina (`origem`: o plantão do suporte, o e-mail, a conferência do Nota) nasce sem conversa:
 * quem a publica é um script, não um agente. Na tela, o chat dela começa no clique em "Abrir chat".
 */
export function duvidaDeRotina(d) {
  return !!(d && typeof d === 'object' && typeof d.origem === 'string' && d.origem.trim());
}

/** O que vai à conversa quando a pessoa abre o chat sem escrever nada no campo da dúvida. */
export const TEXTO_CHAT_ROTINA = 'Quero conversar sobre este caso antes de decidir: resuma o que viu e o que propõe. '
  + 'Não mande nada para fora (cliente, e-mail, publicação) sem o meu ok aqui no chat.';

/** Espera do chat do pedido (os pedidos de dúvida chegam na conversa em 0,3 a 11 s). */
export const ESPERA_CHAT_ROTINA_MS = 120000;

/** Sessão da conversa a que o roteador entregou o pedido `itemId`; '' enquanto ela não existe. */
export function sessaoDoPedido(itemId, orqEstado = estado.orqEstado, sessoes = [...estado.sessoes.values()]) {
  const its = orqEstado && Array.isArray(orqEstado.itens) ? orqEstado.itens : [];
  const it = its.find((x) => x && String(x.id) === String(itemId));
  const cid = it && it.conversa_id !== undefined && it.conversa_id !== null ? String(it.conversa_id).trim() : '';
  if (!cid || cid === '0') return '';
  const ses = (Array.isArray(sessoes) ? sessoes : []).find((s) => s && s.orq && String(s.orq.conversa_id ?? '') === cid && typeof s.sessao === 'string' && s.sessao.trim());
  if (ses) return ses.sessao.trim();
  const convs = orqEstado && Array.isArray(orqEstado.conversas) ? orqEstado.conversas : [];
  const conv = convs.find((c) => c && String(c.id) === cid && typeof c.sessao === 'string' && c.sessao.trim());
  return conv ? conv.sessao.trim() : '';
}

/**
 * Segue o pedido até a conversa dele ter sessão e abre o chat. Escuta `n4t-evento` (`item.entregue`
 * já traz o UUID da sessão sem esperar nova volta de `/api/orq/estado`), `orq-estado`, `sessao` e
 * mantém sonda leve encadeada contra `/api/orq/estado` caso o SSE global perca eventos por lag.
 * Só abre sozinho com o Por ti ainda na tela; fora dele ou no prazo esgotado, fica o aviso.
 */
export function seguirPedidoAteOChat(v, itemId, esperaMs = ESPERA_CHAT_ROTINA_MS, pollMs = 1200) {
  let feito = false;
  let relogio = null;
  let sondaTimer = null;
  let sondaEmVoo = false;
  const areaIni = estado.areaAtiva || '';
  const desligar = [];
  const fim = () => {
    feito = true;
    clearTimeout(relogio);
    clearTimeout(sondaTimer);
    for (const f of desligar.splice(0)) f();
  };
  const abrir = (sid) => {
    if (feito || !sid) return;
    fim();
    if (vistaVisivel(v.raiz)) emitir('abrir-sessao', { sessao: sid, origem: null });
    else avisar(`O chat do pedido #${itemId} começou: abra pela Caixa.`);
  };
  const checarEstado = (orqEst) => {
    if (feito) return false;
    const its = orqEst && Array.isArray(orqEst.itens) ? orqEst.itens : [];
    const it = its.find((x) => x && String(x.id) === String(itemId));
    if (it && it.estado === 'erro') {
      fim();
      avisar(txt(it.erro, `Não foi possível abrir o chat do pedido #${itemId}.`), true);
      return true;
    }
    const sid = sessaoDoPedido(itemId, orqEst);
    if (sid) {
      abrir(sid);
      return true;
    }
    return false;
  };
  const conferir = () => { checarEstado(estado.orqEstado); };
  const aoEventoSse = (ev) => {
    if (feito || !ev || ev.nome !== 'orq.atualizado' || !ev.dados) return;
    const tipo = ev.dados.tipo;
    const det = ev.dados.detalhe && typeof ev.dados.detalhe === 'object' ? ev.dados.detalhe : null;
    if (!det || String(det.item_id ?? det.item ?? '') !== String(itemId)) return;
    if (tipo === 'item.entregue' && typeof det.sessao === 'string' && det.sessao.trim()) {
      abrir(det.sessao.trim());
    } else if (tipo === 'item.erro' && det.passageiro === false) {
      fim();
      avisar(txt(det.erro, `Não foi possível abrir o chat do pedido #${itemId}.`), true);
    }
  };
  let passoPoll = 0;
  const agendarSonda = () => {
    if (feito || !(pollMs > 0) || typeof globalThis.fetch !== 'function') return;
    const atraso = passoPoll === 0 ? pollMs : (passoPoll === 1 ? Math.max(pollMs, 2000) : Math.max(pollMs, 3000));
    passoPoll += 1;
    sondaTimer = setTimeout(async () => {
      if (feito || sondaEmVoo) return;
      if ((estado.areaAtiva || '') !== areaIni) return fim();
      if (!vistaVisivel(v.raiz)) { agendarSonda(); return; }
      sondaEmVoo = true;
      try {
        const qsArea = areaIni ? `?area=${enc(areaIni)}` : '';
        const { dados } = await chamar(`/api/orq/estado${qsArea}`);
        if (feito || (estado.areaAtiva || '') !== areaIni) return;
        if (dados && checarEstado(dados)) return;
      } catch { /* segue tentando até o prazo */ } finally {
        sondaEmVoo = false;
      }
      if (!feito) agendarSonda();
    }, atraso);
  };
  desligar.push(
    ouvir('orq-estado', conferir),
    ouvir('sessao', conferir),
    ouvir('n4t-evento', aoEventoSse),
    ouvir('estado-limpo', fim),
    ouvir('area-trocada', fim),
  );
  relogio = setTimeout(() => {
    if (feito) return;
    fim();
    avisar(`O pedido #${itemId} ainda não chegou a uma conversa; ele segue na Caixa.`);
  }, esperaMs);
  conferir();
  if (!feito) agendarSonda();
  return fim;
}

/**
 * "Abrir chat" da dúvida de rotina: leva o caso para uma conversa (`jeito: 'pedido'`, o mesmo caminho
 * da resposta por texto livre, com o caso junto) e abre o chat quando ela começar. O que a pessoa
 * escreveu no campo vai como instrução; sem nada escrito, vai o TEXTO_CHAT_ROTINA.
 */
function criarBotaoAbrirChatRotina(v, d, card) {
  const bt = botao('Abrir chat', {
    classe: 'fantasma pequeno',
    icone: 'conversas',
    'data-abrir-chat-rotina': String(d.id),
    title: 'Leva este caso para uma conversa e abre o chat (o que estiver escrito no campo vai junto)',
  }, () => abrirChatDaRotina(v, d, typeof card === 'function' ? card() : null, bt));
  return bt;
}

async function abrirChatDaRotina(v, d, art, bt) {
  if (!souPessoa() || bt.disabled) return;
  const acoesEl = art && typeof art.querySelector === 'function' ? art.querySelector('.duv-acoes') : null;
  const campo = acoesEl ? acoesEl.querySelector('input.campo') : null;
  const escrito = campo ? String(campo.value || '').trim() : '';
  const resposta = escrito || TEXTO_CHAT_ROTINA;
  const id = String(d.id);
  bt.disabled = true;
  bt.setAttribute('aria-busy', 'true');
  let dados = null;
  try {
    ({ dados } = await chamar(`/api/orq/duvidas/${enc(d.id)}/responder`, { metodo: 'POST', corpo: { resposta, jeito: 'pedido' }, chave: novaChave() }));
  } catch (e) {
    bt.disabled = false;
    bt.removeAttribute('aria-busy');
    if (e && e.status === 409) {
      avisar('Essa dúvida já foi respondida.');
      emitir('orq-estado');
      return;
    }
    if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    return;
  }
  // a dúvida virou pedido: sai das duas listas (a de /api/orq e a de /api/v1) e do rascunho
  respostaDuvida.set(id, { resp: resposta, ok: true, em: Date.now() });
  const duvN3a = v.n3a && v.n3a.dados && Array.isArray(v.n3a.dados.duvidas) ? v.n3a.dados.duvidas : [];
  for (const x of [d, ...(Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : []), ...duvN3a]) {
    if (x && String(x.id) === id) {
      x.respondida = true;
      x.estado = 'entregue';
    }
  }
  rascunhosDuvida.delete(id);
  if (v.n3a && v.n3a.cartoes) v.n3a.cartoes.delete(`d:${id}`);
  if (v.duvEls) v.duvEls.delete(id);
  emitir('contador');
  v.render();
  const item = dados && dados.item !== undefined && dados.item !== null ? dados.item : (dados && dados.duvida ? dados.duvida.item : null);
  if (item === undefined || item === null || item === '') {
    avisar('O caso foi para uma conversa: ele aparece na Caixa.');
    return;
  }
  avisar(`O caso foi para uma conversa (pedido #${item}): o chat abre assim que ela começar.`);
  seguirPedidoAteOChat(v, item);
}

/** Resolve o id de sessão/conversa para abrir o chat de uma dúvida (`d.sessao` ou `d.conversa_id`). */
export function resolverSessaoDaDuvida(d, sessoes = [...estado.sessoes.values()], orqEstado = estado.orqEstado) {
  if (!d || typeof d !== 'object') return '';
  if (typeof d.sessao === 'string' && d.sessao.trim()) return d.sessao.trim();
  const cidRaw = d.conversa_id ?? d.conversaId;
  const cid = cidRaw !== undefined && cidRaw !== null ? String(cidRaw).trim() : '';
  if (!cid || cid === '0') return '';
  const listaSessoes = Array.isArray(sessoes) ? sessoes : [];
  const sesMatch = listaSessoes.find((s) => entregaLigaSessao({ conversa_id: cid }, s));
  if (sesMatch && sesMatch.sessao) return String(sesMatch.sessao).trim();
  const convs = orqEstado && Array.isArray(orqEstado.conversas) ? orqEstado.conversas : [];
  const convMatch = convs.find((c) => c && String(c.id) === cid && typeof c.sessao === 'string' && c.sessao.trim());
  if (convMatch) return convMatch.sessao.trim();
  return cid;
}

function cartaoDuvida(v, d) {
  st0(v).cartoes ||= new Map();
  const chave = `d:${d.id}`;
  const rascunhoChave = String(d.id);
  const sessaoId = resolverSessaoDaDuvida(d);
  const antigaOuRespondida = Boolean(d.respondida || (d.estado && d.estado !== 'aberta'));
  const assinatura = `${assin(d)}|${sessaoId}`;
  const antigo = v.n3a.cartoes.get(chave);
  // sem conversa (dúvida de rotina), o chat começa no clique
  const chatRotina = (card) => (!sessaoId && duvidaDeRotina(d) && !antigaOuRespondida && souPessoa() && d.pode_responder !== false
    ? { v, d, card } : null);
  const temFoco = typeof document !== 'undefined' && document.activeElement && antigo && antigo.el && typeof antigo.el.contains === 'function' && antigo.el.contains(document.activeElement);
  const temDesfazer = Boolean(antigo && antigo.el && antigo.el.getAttribute && antigo.el.getAttribute('data-desfazer-ativo') === '1');
  // anti-clobbering: o cartão (com o que já foi digitado, foco ou contagem ativa) é reaproveitado entre recargas
  if (antigo && (temFoco || temDesfazer || antigo.assin === assinatura)) {
    sincronizarBotaoAbrirChatNoCab(antigo.el, sessaoId, chatRotina(() => antigo.el));
    if (!temFoco && rascunhosDuvida.has(rascunhoChave) && antigo.campo.value !== rascunhosDuvida.get(rascunhoChave)) {
      antigo.campo.value = rascunhosDuvida.get(rascunhoChave);
    }
    return antigo.el;
  }
  const campo = h('input.campo', { type: 'text', maxlength: '20000', placeholder: 'Responder…', 'aria-label': `Resposta para a dúvida ${txt(d.titulo || d.pergunta)}` });
  if (rascunhosDuvida.has(rascunhoChave)) campo.value = rascunhosDuvida.get(rascunhoChave);
  else if (antigo) campo.value = antigo.campo.value;
  campo.addEventListener('input', () => rascunhosDuvida.set(rascunhoChave, campo.value));
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  const int = new Intencao();
  const responder = async (corpoExtra) => {
    if (!souPessoa()) return mostrar(erro, 'Só uma pessoa responde dúvidas (S-24).');
    const corpo = { ...corpoExtra, origem_entrada: 'app' };
    if (typeof d.resumo === 'string') corpo.resumo = d.resumo;
    if (typeof d.visto_ate_evento_id === 'string') corpo.visto_ate_evento_id = d.visto_ate_evento_id;
    try {
      const r = await int.executar(`/api/v1/por-ti/duvidas/${enc(d.id)}/responder`, { metodo: 'POST', corpo });
      if (r) {
        const respTxt = corpoExtra && typeof corpoExtra.texto === 'string' && corpoExtra.texto.trim()
          ? corpoExtra.texto.trim()
          : (Array.isArray(corpoExtra && corpoExtra.opcoes) && corpoExtra.opcoes.length ? corpoExtra.opcoes.join(', ') : 'respondida');
        marcarDuvidaEncerradaLocal(v, d, 'respondida', respTxt);
        avisar('Dúvida respondida.');
        emitir('orq-estado');
        emitir('contador');
        v.render();
      }
    } catch (e) {
      // resumo divergente ou conflito de pré-condição: não foi respondida, fica com o recado do servidor
      if (e && e.status === 409 && !resumoDivergente(e) && conflitoDuvidaJaEncerrada(e)) {
        marcarDuvidaEncerradaLocal(v, d, 'respondida');
        avisar('Dúvida já respondida.');
        emitir('orq-estado');
        emitir('contador');
        v.render();
        return;
      }
      if (!(e instanceof ErroApi && e.status === 401)) {
        const msgErro = `${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
        mostrar(erro, msgErro);
        avisar(msgErro, true);
      }
    }
  };
  const ops = Array.isArray(d.opcoes) ? d.opcoes.filter((o) => o && (typeof o === 'string' || typeof o.id === 'string')).slice(0, 12) : [];
  const acoesFiscais = acoesFiscaisDaDuvida(d);
  const slotDesfazer = h('div.n3a-desfazer-slot', { hidden: true });
  let desfazerAtivo = null;
  let opsEl = null;
  const btResponder = botao('Responder', { classe: 'primario pequeno', 'data-acao': 'duvida-responder' }, () => enviarLivre());
  const travarOpcoes = (tr) => {
    if (opsEl) for (const bt of opsEl.querySelectorAll('button')) bt.disabled = tr;
    campo.disabled = tr;
    btResponder.disabled = tr;
  };
  const escolherOpcao = (id, rotulo, idx) => {
    if (!souPessoa()) return mostrar(erro, 'Só uma pessoa responde dúvidas (S-24).');
    if (desfazerAtivo) return;
    const acaoFiscal = acoesFiscais.find((a) => a.rotulo === rotulo) || acoesFiscais[idx] || null;
    const planoSubida = !acaoFiscal ? resolverPlanoOpcaoDuvida(d, rotulo) : null;
    travarOpcoes(true);
    if (el && el.setAttribute) el.setAttribute('data-desfazer-ativo', '1');
    v.n3a.desfazeres ||= new Set();
    desfazerAtivo = criarContagemDesfazer({
      rotulo: planoSubida ? `${rotulo} (executar agora)` : rotulo,
      duracaoMs: v.n3aDesfazerMs ?? DESFAZER_MS,
      cont: slotDesfazer,
      aoConfirmar: async () => {
        if (desfazerAtivo) v.n3a.desfazeres.delete(desfazerAtivo);
        desfazerAtivo = null;
        if (el && el.removeAttribute) el.removeAttribute('data-desfazer-ativo');
        if (acaoFiscal) {
          try {
            const res = await executarAcaoFiscalDuvida(d, acaoFiscal);
            marcarDuvidaEncerradaLocal(v, d, 'entregue', rotulo);
            avisar((res && res.resumo) || 'Ação executada.');
            emitir('orq-estado');
            emitir('contador');
            v.render();
          } catch (e) {
            if (e && e.status === 409 && conflitoDuvidaJaEncerrada(e)) {
              marcarDuvidaEncerradaLocal(v, d, 'entregue', rotulo);
              avisar('Dúvida já respondida.');
              emitir('orq-estado');
              emitir('contador');
              v.render();
              return;
            }
            travarOpcoes(false);
            if (!(e instanceof ErroApi && e.status === 401)) {
              const msgErro = mensagemAmigavel(e);
              mostrar(erro, msgErro);
              avisar(msgErro, true);
            }
          }
          return;
        }
        if (planoSubida) {
          const res = await executarPlanoOpcaoDuvida(d, planoSubida, rotulo, { preferirV1: true });
          if (res.ok && res.duvidaRespondida) {
            marcarDuvidaEncerradaLocal(v, d, 'respondida', rotulo);
            avisar(`${res.sucessos.length} ação(ões) executada(s) e dúvida respondida.`);
            v.render();
          } else {
            travarOpcoes(false);
            mostrar(erro, res.falhas[0] || 'Alguma ação falhou; confira os detalhes.');
            v.render();
          }
          return;
        }
        responder({ opcoes: [id] }).finally(() => {
          if (!d.respondida) travarOpcoes(false);
        });
      },
      aoDesfazer: () => {
        if (desfazerAtivo) v.n3a.desfazeres.delete(desfazerAtivo);
        desfazerAtivo = null;
        if (el && el.removeAttribute) el.removeAttribute('data-desfazer-ativo');
        travarOpcoes(false);
        avisar('Envio cancelado.');
      },
    });
    v.n3a.desfazeres.add(desfazerAtivo);
  };
  opsEl = souPessoa() && ops.length ? h('div.perm-opcoes', ops.map((o, idx) => {
    const id = typeof o === 'string' ? o : o.id;
    const rotulo = typeof o === 'string' ? o : txt(o.rotulo, o.id);
    const acaoFiscal = acoesFiscais.find((a) => a.rotulo === rotulo) || acoesFiscais[idx] || null;
    const planoSubida = !acaoFiscal ? resolverPlanoOpcaoDuvida(d, rotulo) : null;
    const b = botao('', {
      classe: planoSubida ? 'primario pequeno' : 'pequeno',
      'data-opcao': id,
      'data-executa-acao': planoSubida ? '1' : undefined,
      title: planoSubida ? `Executa agora (${planoSubida.itens.length} item(ns)) e responde a dúvida` : undefined,
    }, () => escolherOpcao(id, rotulo, idx));
    revelarEm(b, rotulo);
    if (planoSubida) b.append(' ', h('span.n3a-op-exec-tag', '· executa agora'));
    return b;
  })) : null;
  const enviarLivre = () => {
    if (desfazerAtivo || campo.disabled) return;
    const t = campo.value.trim();
    if (t) responder({ texto: t });
  };
  campo.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !desfazerAtivo && !campo.disabled) {
      e.preventDefault();
      enviarLivre();
    }
  });
  const titTxt = cortarPontas(txt(d.titulo));
  const pergTxt = cortarPontas(txt(d.pergunta));
  const textoPerg = titTxt && pergTxt && titTxt !== pergTxt
    ? `${titTxt}\n\n${pergTxt}`
    : (titTxt || pergTxt || 'Dúvida sem descrição');
  const areaDuv = txt(d.area_trabalho || d.area).trim() || estado.areaAtiva;
  const pergEl = h('div.duv-pergunta');
  renderizarTextoDuvida(pergEl, textoPerg, { areaAtiva: areaDuv });
  let ctxEl = null;
  const ctxBruto = txt(d.contexto);
  if (ctxBruto.trim()) {
    ctxEl = h('div.duv-contexto.n3a-contexto');
    renderizarTextoDuvida(ctxEl, ctxBruto.slice(0, 4000), { areaAtiva: areaDuv });
  }
  const elAudio = h('div.n3a-ditado', { hidden: true, role: 'status', 'aria-live': 'polite' });
  const audioCtl = souPessoa() && !antigaOuRespondida ? ligarAudioNoCampo({ campo, painel: elAudio, compacto: true, recuperar: false, aoInserir: () => rascunhosDuvida.set(rascunhoChave, campo.value) }) : null;
  const btCofre = souPessoa() && !antigaOuRespondida
    ? botao('Chave', {
      classe: 'fantasma pequeno',
      'data-acao': 'duvida-salvar-chave',
      title: 'Guardar token/credencial no cofre e citar nesta dúvida sem expor o valor',
    }, async () => {
      const m = await import('./n3a-compositor.js');
      await m.dialogoSegredo({
        campo,
        aoInserir: () => rascunhosDuvida.set(rascunhoChave, campo.value),
      });
    })
    : null;
  const btDescartar = souPessoa()
    ? botao(antigaOuRespondida ? 'Apagar' : 'Descartar', {
      classe: 'fantasma pequeno',
      'data-acao': 'duvida-descartar',
    }, () => descartarDuvidaOtimista(d, {
      preferirV1: true,
      aoMudar: () => {
        v.n3a.cartoes.delete(chave);
        v.render();
      },
    }))
    : null;
  const acoesRodape = [];
  if (antigaOuRespondida && btDescartar) acoesRodape.push(btDescartar);
  const rotina = chatRotina(() => el);
  const el = h('article.cartao.permissao.duvida.n3a-duvida', { 'data-duvida-n3a': txt(d.id) },
    h('div.perm-cab',
      criarAvatar(txt(d.agente, 'agente'), 'esperando_permissao', 'm', undefined, { animar: false }),
      h('div.perm-id',
        h('div.perm-titulo', d.agente ? `@${txt(d.agente)}` : 'Dúvida'),
        h('div.perm-sessao',
          d.agente ? h('span.selo.vez', 'Dúvida') : null,
          d.origem ? h('span.selo', txt(d.origem)) : null,
          d.criado_em ? h('span.apoio', formatarHoraAviso(d.criado_em)) : null)),
      h('div.perm-cab-acoes',
        sessaoId ? criarBotaoAbrirChat(sessaoId) : (rotina ? criarBotaoAbrirChatRotina(v, d, rotina.card) : null),
        botao('Ouvir', { classe: 'fantasma pequeno', icone: 'altoFalante', 'data-acao': 'ouvir-duvida', title: 'Ouvir dúvida em voz alta' }, () => ouvirTexto(textoPerg)))),
    pergEl,
    ctxEl,
    antigaOuRespondida ? null : opsEl,
    slotDesfazer,
    souPessoa() && !antigaOuRespondida ? elAudio : null,
    souPessoa()
      ? (antigaOuRespondida
        ? null
        : h('div.acoes.duv-acoes', campo, audioCtl.btMic, audioCtl.inputArquivo, btCofre, btResponder, btDescartar))
      : h('div.perm-nota', 'Só uma pessoa responde dúvidas.'),
    erro,
    acoesRodape.length ? h('div.acoes', acoesRodape) : null,
  );
  v.n3a.cartoes.set(chave, { el, campo, assin: assinatura });
  return el;
}

const st0 = (v) => v.n3a;
const resumoDivergente = (e) => !!(e && typeof e.codigo === 'string' && e.codigo.endsWith('.resumo_divergente'));
const assin = (x) => JSON.stringify([x.id, x.titulo, x.pergunta, x.contexto, x.opcoes, x.situacao, x.lido, x.respondida]);
// Envio: qualquer mudança no que sai (destino, assunto, canal, prévia, resumo) refaz o cartão e
// volta ao passo 1; "Sim, enviar agora" nunca confirma um conteúdo que a pessoa não viu.
const assinEnvio = (x) => JSON.stringify([x.id, x.situacao, x.canal, x.destinatario, x.destino, x.assunto, x.previa, x.conteudo, x.resumo, x.agente, x.app]);
const mostrar = (el, m) => {
  el.hidden = !m;
  el.textContent = m || '';
};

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

function secaoAvisos(v) {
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
  const acaoLote = souPessoa() && resumoNaoLidos(st).total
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
  return h('section.n3a-porti-sec', { 'data-estado-n3a': st.situacao.avisos }, topo, corpo, rodape);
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
      !a.lido && souPessoa() ? botao('Marcar como lido', { classe: 'pequeno', 'data-acao': 'aviso-lido' }, () => marcarLidos(v, [a.id])) : null,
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

// ---------------------------------------------------------------------------
// Envios (ações externas em dois passos)
// ---------------------------------------------------------------------------
function secaoEnvios(v, compacta = false) {
  const st = v.n3a;
  const lista = st.dados.envios.filter(pendenteEnvio);
  const rotinas = rotinasPendentesAprovacao(st);
  if (!lista.length && !rotinas.length) {
    if (compacta) return null;
    if (st.situacao.envios === 'ausente') {
      return h('div.estado-vazio', { 'data-vazio': 'n3a-envios' }, h('h2', 'Nenhum envio esperando'), h('p', 'Ações externas preparadas por agentes ou apps (e-mail, mensagem, publicação) e rotinas aguardando aprovação esperam aqui a tua confirmação.'));
    }
    return estadoCarga(v, 'envios', 'Nenhum envio esperando', 'Ações externas preparadas por agentes ou apps (e-mail, mensagem, publicação) e rotinas aguardando aprovação esperam aqui a tua confirmação.');
  }
  const teto = Number.isFinite(st.rotinasTeto) && st.rotinasTeto > 0 ? st.rotinasTeto : null;
  const totalPend = Math.max(Number(st.rotinasTotalPendentes) || 0, rotinas.length);
  const noTeto = Boolean(teto && rotinas.length > 0 && totalPend >= teto);
  const rotuloPend = rotinas.length === 1 ? 'rotina aguardando aprovação' : 'rotinas aguardando aprovação';
  const textoFaixa = noTeto
    ? `Rotinas aguardando aprovação: ${totalPend}/${teto} (teto atingido — aprove ou recuse ao menos uma para liberar novas propostas).`
    : teto
      ? `${rotinas.length} ${rotuloPend} (${totalPend}/${teto} do teto).`
      : totalPend > rotinas.length
        ? `${rotinas.length} ${rotuloPend} (${totalPend} no total).`
        : `${rotinas.length} ${rotuloPend}.`;
  const faixaRotinas = rotinas.length ? h(`div.n3a-rotinas-faixa${noTeto ? '.teto' : ''}`, {
    'data-rotinas-resumo': teto ? `${totalPend}/${teto}` : String(totalPend),
    role: noTeto ? 'status' : undefined,
  },
    h('span.n3a-rotinas-faixa-txt', textoFaixa),
    botao('Ver na Agenda', { classe: 'fantasma pequeno', 'data-acao': 'porti-rotinas-agenda' }, () => emitir('navegar', { vista: 'agenda', subvista: 'rotinas' }))) : null;
  const faixaSsh = criarFaixaLimparSsh(v, lista.filter((e) => e && e.canal === 'servidor_ssh'));
  return h('section.n3a-porti-sec', { 'aria-label': 'Envios e rotinas esperando confirmação' },
    faixaRotinas,
    faixaSsh,
    h('ul.lista', [
      ...rotinas.map((r) => h('li.porti-item', cartaoRotinaPendente(v, r))),
      ...lista.map((e) => h('li.porti-item', cartaoEnvio(v, e))),
    ]));
}

function cartaoEnvio(v, e) {
  v.n3a.cartoes ||= new Map();
  const chave = `e:${e.id}`;
  const sessaoId = resolverSessaoDaDuvida(e);
  const assinatura = `${assinEnvio(e)}|${sessaoId}`;
  const ant = v.n3a.cartoes.get(chave);
  if (ant && ant.assin === assinatura) return ant.el;
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  const int = new Intencao();
  const ehAdmin = e.canal === 'admin_chat';
  const ehServidorS24 = e.canal === 'servidor_ssh';
  const decidir = async (decisao) => {
    if (!souPessoa()) return mostrar(erro, 'Só uma pessoa confirma envios (S-24).');
    mostrar(erro, '');
    try {
      if (ehServidorS24) {
        const aprovar = decisao === 'confirmar';
        const { dados } = await decidirPedidoS24(e, {
          aprovar,
          reemitirSeExpirado: true,
          responderDuvida: true,
        });
        if (dados && dados.situacao === 'sem_efeito') {
          const mot = txt(dados.motivo);
          if (mot === 'resumo_diferente') {
            mostrar(erro, 'O pedido mudou no servidor: atualize e confira antes de aprovar.');
            return;
          }
          e.situacao = mot === 'vencida' ? 'vencido' : 'confirmado';
          avisar(mot === 'vencida' ? 'Pedido SSH expirado.' : 'Pedido SSH já decidido.');
          v.render();
          return;
        }
        e.situacao = aprovar ? 'confirmado' : 'cancelado';
        const okExec = !aprovar || !(dados && dados.resultado && dados.resultado.ok === false);
        const duvResp = Boolean(dados && dados.duvida_respondida);
        if (duvResp && dados.duvida_id) {
          const idStr = String(dados.duvida_id);
          for (const x of (Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : [])) {
            if (x && String(x.id) === idStr) { x.respondida = true; x.estado = 'respondida'; }
          }
          const duvN3a = v.n3a && v.n3a.dados && Array.isArray(v.n3a.dados.duvidas) ? v.n3a.dados.duvidas : [];
          for (const x of duvN3a) {
            if (x && String(x.id) === idStr) { x.respondida = true; x.estado = 'respondida'; }
          }
          if (v.duvEls) v.duvEls.delete(idStr);
          if (v.n3a && v.n3a.cartoes) v.n3a.cartoes.delete(`d:${idStr}`);
        }
        avisar(aprovar
          ? (duvResp
            ? (okExec ? 'Operação SSH aprovada, executada e dúvida respondida.' : 'Operação SSH executada com erro e dúvida respondida.')
            : (okExec ? 'Operação SSH aprovada e executada.' : 'Operação SSH executada com erro.'))
          : (duvResp ? 'Operação SSH negada e dúvida respondida.' : 'Operação SSH negada.'));
        emitir('orq-estado');
        emitir('n3a-porti');
        emitir('contador');
        v.render();
        return;
      }
      const corpo = { decisao, origem_entrada: 'app' };
      if (typeof e.resumo === 'string') corpo.resumo = e.resumo;
      const r = await int.executar(`/api/v1/por-ti/envios/${enc(e.id)}/responder`, { metodo: 'POST', corpo });
      if (r) {
        e.situacao = decisao === 'confirmar' ? 'confirmado' : 'cancelado';
        avisar(decisao === 'confirmar' ? 'Envio confirmado.' : 'Envio cancelado.');
        v.render();
      }
    } catch (err) {
      if (!(err instanceof ErroApi && err.status === 401)) mostrar(erro, `${mensagemAmigavel(err)}${err && err.codigo ? ` (${err.codigo})` : ''}`);
    }
  };
  const passo2 = h('div.n3a-envio-confirma', {
    hidden: true,
    role: 'group',
    'aria-label': ehServidorS24
      ? 'Confirmar operação SSH'
      : ehAdmin
        ? 'Confirmar alteração administrativa'
        : 'Confirmar envio',
  },
    h('p', ehServidorS24
      ? 'Aprovar e executar esta operação no servidor agora?'
      : ehAdmin
        ? 'Aplicar esta alteração administrativa agora?'
        : `Isto sai do ${PRODUTO} e não dá para desfazer. Confirmar?`),
    h('div.acoes',
      botao('Voltar', { classe: 'pequeno' }, () => {
        passo2.hidden = true;
        passo1.hidden = false;
      }),
      botao(
        ehServidorS24 ? 'Sim, executar agora' : ehAdmin ? 'Sim, aplicar agora' : 'Sim, enviar agora',
        { classe: 'primario pequeno', 'data-acao': 'envio-confirmar-2' },
        () => decidir('confirmar'),
      )));
  const exigePasskeyDireto = ehServidorS24 && Number(e.nivel_acao) >= 3;
  const podeCriarFiltro = Boolean(
    estado.eu && estado.eu.tipo_ator === 'pessoa' && estado.eu.papel === 'administrador'
    && (ehServidorS24 || e.canal === 'conector'),
  );
  const btSempreLiberar = podeCriarFiltro
    ? botao('Sempre liberar…', {
      classe: 'fantasma pequeno',
      'data-acao': 'envio-sempre-liberar',
      title: 'Criar regra em Filtros de revisão para não pedir revisão neste padrão',
    }, () => {
      import('./n4t-filtros-revisao.js')
        .then((m) => m.abrirModalCriarFiltroDePedido(
          ehServidorS24
            ? { tipo: 'servidor_ssh', ...e }
            : { tipo: 'conector', ...e },
          { aoSalvarEAprovar: () => decidir('confirmar') },
        ))
        .catch((err) => mostrar(erro, mensagemAmigavel(err)));
    })
    : null;
  const passo1 = h('div.acoes',
    botao(
      ehServidorS24 ? 'Aprovar operação SSH' : ehAdmin ? 'Confirmar alteração' : 'Confirmar envio',
      { classe: 'primario pequeno', 'data-acao': 'envio-confirmar' },
      () => {
        if (exigePasskeyDireto) {
          decidir('confirmar');
          return;
        }
        passo1.hidden = true;
        passo2.hidden = false;
      },
    ),
    btSempreLiberar,
    botao(ehServidorS24 ? 'Negar' : 'Cancelar', { classe: 'pequeno', 'data-acao': 'envio-cancelar' }, () => decidir('cancelar')));
  const previa = h('pre.n3a-envio-previa');
  revelarEm(previa, txt(e.previa || e.conteudo).slice(0, 20000));
  const textoOuvirEnvio = ehServidorS24
    ? `Operação SSH no servidor ${txt(e.destinatario || e.destino)}. ${txt(e.titulo || e.assunto || '')}`
    : `${txt(e.titulo || e.assunto || 'Envio pendente')}. ${txt(e.previa || '').slice(0, 400)}`;
  const el = h(ehServidorS24 ? 'article.cartao.permissao.duvida.n3a-duvida.n3a-envio' : 'article.cartao.n3a-envio', { 'data-envio': txt(e.id), ...(ehServidorS24 ? { 'data-envio-canal': 'servidor_ssh' } : {}) },
    h('div.perm-cab',
      criarAvatar(txt(e.agente || e.app, 'app'), 'esperando_permissao', 'm', undefined, { animar: false }),
      h('div.perm-id',
        h('div.perm-titulo', ehServidorS24
          ? (e.agente ? `@${txt(e.agente)}` : txt(e.titulo, 'Operação SSH pendente'))
          : ehAdmin
            ? txt(e.titulo, 'Alteração administrativa')
            : `Envio por ${txt(e.canal, 'canal externo')}`),
        h('div.perm-sessao',
          ehServidorS24 ? h('span.selo.vez', 'Operação SSH') : (e.agente ? h('span.agente-nome', `@${txt(e.agente)}`) : null),
          ehServidorS24 && Number(e.nivel_acao) >= 3 ? h('span.selo.erro', 'Nível 3') : null,
          ehServidorS24 && pedidoSshAntigo(e) ? h('span.selo.n3a-ssh-antigo', 'Antigo') : null,
          ehServidorS24 && e.destinatario ? h('span.selo', txt(e.destinatario)) : null,
          !ehServidorS24 && e.app ? h('span.selo', txt(e.app)) : null,
          e.criado_em ? h('span.apoio', formatarHoraAviso(e.criado_em)) : null)),
      h('div.perm-cab-acoes',
        sessaoId ? criarBotaoAbrirChat(sessaoId) : null,
        ehServidorS24 ? botao('Ouvir', { classe: 'fantasma pequeno', icone: 'altoFalante', 'data-acao': 'ouvir-envio', title: 'Ouvir operação SSH em voz alta' }, () => ouvirTexto(textoOuvirEnvio)) : null)),
    ehServidorS24 && e.titulo ? h('div.duv-pergunta', h('p', revelado('strong', txt(e.titulo)))) : null,
    h('p', ehServidorS24 ? 'Servidor: ' : 'Para: ', revelado('strong', txt(e.destinatario || e.destino, '—'))),
    e.assunto ? h('p', 'Assunto: ', revelado('span', txt(e.assunto))) : null,
    previa,
    souPessoa() ? h('div', passo1, passo2) : h('div.perm-nota', 'Só uma pessoa confirma envios.'),
    erro);
  v.n3a.cartoes.set(chave, { el, assin: assinatura });
  return el;
}
