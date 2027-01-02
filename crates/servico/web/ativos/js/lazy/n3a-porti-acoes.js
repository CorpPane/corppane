// Submódulo de ações de Por ti: Entregáveis, Esperando teu ok, Permissões coleta, Rotinas e Envios.
// Extraído de n3a-porti.js (sem importações circulares). CSP C-8 / Trusted Types: só h() e textContent.

import { h, botao } from '../dom.js';
import { chamar, novaChave, Intencao, ErroApi, mensagemAmigavel, enc } from '../api.js';
import { rascunhosDuvida, duvidasDescartadas } from '../vistas.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { estado, emitir, ouvir, vistaVisivel, duvidaAberta, podeEscrever, respostaDuvida } from '../estado.js';
import { criarAvatar } from '../avatar.js';
import { txt, tempoRelativo, PRODUTO } from '../util.js';
import {
  motivoEsperaSessao, rotuloEsperandoOk, entregaLigaSessao, orqEsperandoOk,
} from './n3a-lembrete.js';
import { podeAprovarSubidaOk, entregasParaAprovarSessao, aprovarSubidaOk } from './n3a-subir-ok.js';
import { pedidoSshAntigo, criarFaixaLimparSsh } from './n3a-ssh-limpar.js';
import { ouvirTexto } from './n3a-narrador.js';
import {
  resolverIdentidadeConversa, resolverColaboradores, criarBotaoCopiarId,
  criarSeloAgenteIdent, criarFaixaColaboradores,
} from './n3a-identidade-conversa.js';
import {
  decidirPedidoS24,
  coletarPermissoesDaDuvida,
  permissaoPendente,
} from './n3a-duvida-permissoes.js';
import {
  formatarHoraAviso, resolverSessaoPorConversaId, renderizarTextoDuvida, estadoCarga, totalNaoLidosServidor,
} from './n3a-porti-avisos.js';
import { inserirAntes } from './n3a-compositor.js';

const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';
const revelado = (tag, texto) => { const el = h(tag); revelarEm(el, texto); return el; };
const mostrar = (el, m) => { el.hidden = !m; el.textContent = m || ''; };
export const assinEnvio = (x) => JSON.stringify([x.id, x.situacao, x.canal, x.destinatario, x.destino, x.assunto, x.previa, x.conteudo, x.resumo, x.agente, x.app]);
export const pendenteEnvio = (e) => e && (!e.situacao || e.situacao === 'pendente');

export const okConcluidos = new Set();
export const entregaveisConferidos = new Set();
export const rotinasDecididasLocal = new Map();

export function limparEstadoAcoes() {
  okConcluidos.clear();
  entregaveisConferidos.clear();
  rotinasDecididasLocal.clear();
}

let depsAcoes = {
  cartaoDuvida: () => null,
  aoCarregar: () => {},
  abrirFiltroRevisao: null,
};
export function configurarAcoesDeps(d) { depsAcoes = { ...depsAcoes, ...d }; }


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

export function marcarDuvidaEncerradaLocal(v, d, estadoAlvo = 'respondida', respTexto = 'respondida') {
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

export function duvidasVisiveis(st) {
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


/** Mescla `permissoes_vinculadas` e `acoes_subidas` caso uma das fontes (`/api/orq/estado` ou `/api/v1/por-ti/duvidas`) tenha chegado antes. */
export function mesclarPermissoesDuvida(d, fallback) {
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

export function secaoPermissoesNucleo(v) {
  const pe = coletarPermissoesPorTi(v);
  if (!pe.total) return null;
  const itens = [];
  for (const d of pe.duvidasOrq) {
    if (typeof v.cartaoDuvida === 'function') itens.push(v.cartaoDuvida(d));
  }
  for (const d of pe.duvidasN3a) {
    itens.push(h('li.porti-item', depsAcoes.cartaoDuvida(v, d)));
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

export function secaoEsperandoOk(v) {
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

export function secaoEntregaveis(v, compacta = false) {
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
  const barraLoteEnt = itens.length >= 2
    ? h('div.porti-lote-barra', { role: 'region', 'aria-label': 'Ações em lote de entregáveis' },
      h('span', `${itens.length} entregáveis aguardando conferência`),
      botao(`Conferir todos (${itens.length})`, {
        classe: 'primario pequeno',
        'data-acao': 'ent-conferir-todos',
      }, () => marcarTodosEntregaveisConferidos(v, itens)))
    : null;
  const cab = h('div.n3a-ent-topo',
    h('h2', compacta ? 'Entregáveis para conferir' : 'Entregáveis'),
    null);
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
  })),
  barraLoteEnt);
}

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
      if (e && e.status === 409) depsAcoes.aoCarregar(v, true);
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

/** Botão padrão "Abrir chat" para o cabeçalho dos cartões de Por ti. */
export function criarBotaoAbrirChat(sessaoId) {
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
export function sincronizarBotaoAbrirChatNoCab(art, sessaoId, rotina = null) {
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
export function criarBotaoAbrirChatRotina(v, d, card) {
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


// ---------------------------------------------------------------------------
// Envios (ações externas em dois passos)
// ---------------------------------------------------------------------------
export function secaoEnvios(v, compacta = false) {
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

export function cartaoEnvio(v, e) {
  v.n3a.cartoes ||= new Map();
  const chave = `e:${e.id}`;
  const sessaoId = resolverSessaoDaDuvida(e);
  const assinatura = `${assinEnvio(e)}|${sessaoId}`;
  const ant = v.n3a.cartoes.get(chave);
  if (ant && ant.assin === assinatura) return ant.el;
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  const int = new Intencao();
  const ehAdmin = e.canal === 'admin_chat';
  const ehOperar = ehAdmin && e.destino === 'operar';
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
        avisar(decisao === 'confirmar'
          ? (ehOperar ? 'Operação aprovada e executada.' : 'Envio confirmado.')
          : (ehOperar ? 'Operação negada.' : 'Envio cancelado.'));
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
      : ehOperar
        ? 'Confirmar operação CorpPane'
        : ehAdmin
          ? 'Confirmar alteração administrativa'
          : 'Confirmar envio',
  },
    h('p', ehServidorS24
      ? 'Aprovar e executar esta operação no servidor agora?'
      : ehOperar
        ? 'Aprovar e executar esta operação do CorpPane agora?'
        : ehAdmin
          ? 'Aplicar esta alteração administrativa agora?'
          : `Isto sai do ${PRODUTO} e não dá para desfazer. Confirmar?`),
    h('div.acoes',
      botao('Voltar', { classe: 'pequeno' }, () => {
        passo2.hidden = true;
        passo1.hidden = false;
      }),
      botao(
        ehServidorS24 || ehOperar ? 'Sim, executar agora' : ehAdmin ? 'Sim, aplicar agora' : 'Sim, enviar agora',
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
      if (depsAcoes.abrirFiltroRevisao) {
        depsAcoes.abrirFiltroRevisao(ehServidorS24 ? { tipo: 'servidor_ssh', ...e } : { tipo: 'conector', ...e }, () => decidir('confirmar'), (err) => mostrar(erro, mensagemAmigavel(err)));
      }
    })
    : null;
  const passo1 = h('div.acoes',
    botao(
      ehServidorS24 ? 'Aprovar operação SSH' : ehOperar ? 'Aprovar e executar' : ehAdmin ? 'Confirmar alteração' : 'Confirmar envio',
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
    botao(ehServidorS24 || ehOperar ? 'Negar' : 'Cancelar', { classe: 'pequeno', 'data-acao': 'envio-cancelar' }, () => decidir('cancelar')));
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
          ehServidorS24 ? h('span.selo.vez', 'Operação SSH') : ehOperar ? h('span.selo.vez', 'Operação CorpPane') : (e.agente ? h('span.agente-nome', `@${txt(e.agente)}`) : null),
          ehOperar && e.agente ? h('span.agente-nome', `@${txt(e.agente)}`) : null,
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