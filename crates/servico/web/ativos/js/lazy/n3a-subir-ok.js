// Aprovação direta de subida em conversas/cartões "Esperando teu ok · Subir" e atualização
// imediata do estado local ao aprovar ou enviar mensagem.
// Carregado sob demanda por n3a-porti.js, n3a-lembrete.js, n3a-topo-conversa.js e n3a-conversa.js.
// CSP C-8 / Trusted Types: sem estilo inline nem innerHTML.

import { api, chamar, enc, novaChave, mensagemAmigavel } from '../api.js';
import { confirmar, avisar } from '../dialogos.js';
import {
  estado, emitir, atualizarSessao, podeEscrever, duvidaAberta, aindaValido, sinalAreaAtual,
} from '../estado.js';
import { txt } from '../util.js';
import { podeDecidir } from './n3b-base.js';

/** Mesmo commit (prefixo >= 7 chars, compatível com n3b-subir.js). */
function mesmoCommitOk(a, b) {
  const x = txt(a).trim().toLowerCase();
  const y = txt(b).trim().toLowerCase();
  if (!x || !y) return x === y;
  const n = Math.min(x.length, y.length);
  return n >= 7 && x.slice(0, n) === y.slice(0, n);
}

/** True se a pessoa atual pode aprovar subida (S-4/S-24: pessoa + escrita + subir_aprovar). */
export function podeAprovarSubidaOk() {
  return podeEscrever() && podeDecidir('subir_aprovar');
}

function listaEntregasDe(orq) {
  const o = orq && typeof orq === 'object' ? orq : {};
  const a = Array.isArray(o.entregas) ? o.entregas : [];
  const b = o.subidas && Array.isArray(o.subidas.entregas) ? o.subidas.entregas : [];
  if (!b.length) return a;
  const vistos = new Set(a.map((e) => e && String(e.id)));
  return a.concat(b.filter((e) => e && !vistos.has(String(e.id))));
}

function entregaLigaConversa(e, s) {
  if (!e || !s) return false;
  const sid = txt(s.sessao).trim();
  if (sid && e.sessao && String(e.sessao) === sid) return true;
  const cid = e.conversa_id !== undefined && e.conversa_id !== null ? String(e.conversa_id) : '';
  const orqCid = s.orq && s.orq.conversa_id !== undefined && s.orq.conversa_id !== null
    ? String(s.orq.conversa_id)
    : '';
  return Boolean(cid && orqCid && cid === orqCid);
}

/**
 * Resolve entregas `pronta` (ou a entrega explícita passada em `entregaDireta`) vinculadas
 * à sessão/conversa — primeiro por vínculo direto (`conversa_id`/`sessao`), depois por `#NNNN`
 * citado em `orq.espera` quando inequívoco.
 */
export function entregasParaAprovarSessao(s, orq = estado.orqEstado, entregaDireta = null) {
  if (entregaDireta && (entregaDireta.estado === 'pronta' || entregaDireta.estado === 'falhou')) {
    return [entregaDireta];
  }
  const todas = listaEntregasDe(orq);
  const prontas = todas.filter((e) => e && e.estado === 'pronta');
  if (!prontas.length || !s) return [];
  const diretas = prontas.filter((e) => entregaLigaConversa(e, s));
  if (diretas.length) return diretas;
  const espera = txt(s.orq && s.orq.espera);
  if (!espera) return [];
  const ids = new Set();
  for (const m of espera.matchAll(/#(\d{2,7})\b/g)) ids.add(m[1]);
  if (!ids.size) return [];
  return prontas.filter((e) => e.id !== undefined && e.id !== null && ids.has(String(e.id)));
}

function aplicarSituacaoLocal(sid, parcialOrq) {
  if (!sid) return;
  const atual = estado.sessoes.get(sid);
  const orq = { ...(atual && atual.orq && typeof atual.orq === 'object' ? atual.orq : {}), ...parcialOrq };
  atualizarSessao(sid, { orq });
  emitir('n3a-situacao', { sessao: sid, orq });
  emitir('contador');
}

function marcarEntregasSubindoLocal(ids) {
  if (!ids.length || !estado.orqEstado || typeof estado.orqEstado !== 'object') return;
  const set = new Set(ids.map((x) => String(x)));
  const atualizarLista = (arr) => {
    if (!Array.isArray(arr)) return;
    for (const e of arr) {
      if (e && set.has(String(e.id))) e.estado = 'subindo';
    }
  };
  atualizarLista(estado.orqEstado.entregas);
  if (estado.orqEstado.subidas) atualizarLista(estado.orqEstado.subidas.entregas);
}

/**
 * Aprova subida diretamente a partir de um item/conversa em "Esperando teu ok · Subir":
 * - Com entrega(s) `pronta`/`falhou` vinculada(s): confirma commit, relê o servidor (anti-TOCTOU),
 *   aprova (`sobe=dona`/migration via `/entregas/{id}/aprovar`; release via `/lotes/aprovar` +
 *   `/lotes/{id}/mandar`) e atualiza o status local imediatamente.
 * - Sem entrega `pronta` vinculada: confirma com a pessoa e envia `"Aprovado, pode subir."` na
 *   conversa (`POST /api/v1/sessoes/{id}/mensagens`), tirando a conversa de "Esperando teu ok".
 */
export async function aprovarSubidaOk({
  sessaoObj = null,
  sessao = '',
  entrega = null,
  titulo = '',
  espera = '',
  onSucesso = null,
} = {}) {
  if (!podeAprovarSubidaOk()) return false;
  const sid = txt(sessao || (sessaoObj && sessaoObj.sessao)).trim();
  const sObj = sessaoObj || (sid ? estado.sessoes.get(sid) : null);
  const entregasAlvo = entregasParaAprovarSessao(sObj, estado.orqEstado, entrega);

  if (entregasAlvo.length) {
    const primeira = entregasAlvo[0];
    const shaInteiro = txt(primeira.sha).trim();
    const shaCurto = shaInteiro.slice(0, 10);
    const viaDonaInicial = txt(primeira.sobe) === 'dona' || Boolean(txt(primeira.migracao));
    const resumoLista = entregasAlvo
      .map((e) => `#${e.id} ${txt(e.produto || e.repo, 'entrega')}${e.branch ? ` (${txt(e.branch)})` : ''}${e.sha ? ` · ${txt(e.sha).slice(0, 10)}` : ''}`)
      .join('; ');
    const ok = await confirmar({
      titulo: entregasAlvo.length === 1
        ? (shaCurto ? `Aprovar e subir ${shaCurto}?` : `Aprovar entrega #${primeira.id}?`)
        : `Aprovar e subir ${entregasAlvo.length} entregas?`,
      texto: `${resumoLista}. ${viaDonaInicial && entregasAlvo.length === 1
        ? 'Aprova e manda subir pela conversa dona.'
        : 'Aprova e envia para o fluxo de subida supervisionado.'}`,
      rotuloOk: 'Aprovar subida',
    });
    if (!ok) return false;

    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    try {
      // Relê do servidor antes de aprovar para impedir aprovação de commit alterado (mesma trava de orq-subir.js).
      let novo;
      try {
        ({ dados: novo } = await api.orqEstado(area, 'subir', '', sinalAreaAtual(), true));
      } catch (e) {
        if (e && e.name === 'AbortError') return false;
        if (aindaValido(ger, area)) {
          avisar(`Não deu pra conferir o commit agora (${mensagemAmigavel(e)}). Nada foi aprovado; tente de novo.`, true);
        }
        return false;
      }
      if (!aindaValido(ger, area)) return false;
      estado.orqEstado = novo;
      estado.orqDisponivel = true;

      const atuais = listaEntregasDe(novo);
      const aprovadasIds = [];
      for (const alvo of entregasAlvo) {
        const atual = atuais.find((x) => String(x && x.id) === String(alvo.id)) || null;
        if (!atual || (atual.estado !== 'pronta' && atual.estado !== 'falhou')) {
          avisar(`A entrega #${alvo.id} não está mais esperando aprovação.`, true);
          emitir('orq-estado');
          return false;
        }
        const shaAlvo = txt(alvo.sha).trim();
        if (shaAlvo && !mesmoCommitOk(atual.sha, shaAlvo)) {
          avisar(`A entrega #${alvo.id} mudou de commit (agora ${txt(atual.sha).slice(0, 10)}). Confira e aprove de novo.`, true);
          emitir('orq-estado');
          return false;
        }
        const shaConf = txt(atual.sha).trim() || shaAlvo;
        const viaDona = txt(atual.sobe) === 'dona' || Boolean(txt(atual.migracao));
        if (viaDona) {
          const corpo = shaConf ? { sha_esperado: shaConf, commit_confirmado: shaConf } : {};
          await api.orqAprovarEntrega(atual.id, corpo);
        } else {
          const corpo = { entregas: [atual.id] };
          if (shaConf) {
            corpo.sha_esperado = { [atual.id]: shaConf };
            corpo.commit_confirmado = shaConf;
          }
          const { dados: dApr } = await api.orqAprovarLote(corpo);
          const loteId = Number(dApr && (dApr.lote_id ?? dApr.lote ?? dApr.id)) || 0;
          if (loteId > 0) {
            await api.orqMandarLote(loteId);
          }
        }
        aprovadasIds.push(atual.id);
      }
      if (!aindaValido(ger, area)) return false;
      marcarEntregasSubindoLocal(aprovadasIds);
      if (sid) {
        aplicarSituacaoLocal(sid, {
          situacao: 'trabalhando',
          espera: '',
          esperando_ok: false,
          motivo_espera: null,
        });
      }
      avisar(aprovadasIds.length === 1
        ? `Entrega #${aprovadasIds[0]} aprovada para subir.`
        : `${aprovadasIds.length} entregas aprovadas para subir.`);
      emitir('orq-estado');
      emitir('contador');
      if (typeof onSucesso === 'function') onSucesso({ tipo: 'entrega', ids: aprovadasIds });
      return true;
    } catch (e) {
      if (aindaValido(ger, area)) avisar(mensagemAmigavel(e), true);
      return false;
    }
  }

  // Sem entrega `pronta` cadastrada: envia o ok explícito na conversa para o agente subir.
  if (!sid) {
    avisar('Não há entrega pronta nem conversa vinculada para aprovar.', true);
    return false;
  }
  const tit = txt(titulo || (sObj && sObj.titulo) || sid);
  const det = txt(espera || (sObj && sObj.orq && sObj.orq.espera)).trim();
  const ok = await confirmar({
    titulo: 'Aprovar subida nesta conversa?',
    texto: `${tit}${det ? ` — ${det.slice(0, 220)}` : ''}. Vai enviar "Aprovado, pode subir." na conversa e atualizar o status na hora.`,
    rotuloOk: 'Aprovar e enviar',
  });
  if (!ok) return false;

  try {
    await chamar(`/api/v1/sessoes/${enc(sid)}/mensagens`, {
      metodo: 'POST',
      corpo: { texto: 'Aprovado, pode subir.' },
      chave: novaChave(),
    });
    aplicarSituacaoLocal(sid, {
      situacao: 'trabalhando',
      espera: '',
      esperando_ok: false,
      motivo_espera: null,
    });
    avisar('Aprovação de subida enviada.');
    emitir('orq-estado');
    if (typeof onSucesso === 'function') onSucesso({ tipo: 'conversa', sessao: sid });
    return true;
  } catch (e) {
    avisar(mensagemAmigavel(e), true);
    return false;
  }
}

function conversaTemDuvidaAberta(cid) {
  const id = cid !== undefined && cid !== null ? String(cid).trim() : '';
  if (!id || id === '0') return false;
  const listas = [
    Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : [],
    estado.n3aPorTi && Array.isArray(estado.n3aPorTi.duvidas) ? estado.n3aPorTi.duvidas : [],
  ];
  for (const lista of listas) {
    for (const d of lista) {
      if (d && String(d.conversa_id ?? '') === id && duvidaAberta(d)) return true;
    }
  }
  return false;
}

/**
 * Atualização imediata ao enviar mensagem humana numa conversa (`n3a-conversa.js:enviado`):
 * sai de "Esperando teu ok" na hora sem aguardar o próximo poll, preservando o selo apenas
 * quando ainda existe dúvida aberta ou entrega `pronta` vinculada.
 */
export function limparEsperaLocalAoEnviar(c) {
  const sid = txt(c && c.sessao).trim();
  if (!sid) return false;
  const ses = estado.sessoes.get(sid) || null;
  const orq = {
    ...(ses && ses.orq && typeof ses.orq === 'object' ? ses.orq : {}),
    ...(c && c.info && c.info.orq && typeof c.info.orq === 'object' ? c.info.orq : {}),
  };
  if (orq.situacao !== 'esperando' && orq.esperando_ok !== true) return false;
  if (conversaTemDuvidaAberta(orq.conversa_id)) return false;
  const sObj = { ...(ses || {}), ...(c && c.info ? c.info : {}), sessao: sid, orq };
  if (entregasParaAprovarSessao(sObj, estado.orqEstado).length) return false;

  const novoOrq = {
    ...orq,
    situacao: 'trabalhando',
    espera: '',
    esperando_ok: false,
    motivo_espera: null,
  };
  if (c && c.info) c.info.orq = novoOrq;
  aplicarSituacaoLocal(sid, novoOrq);
  return true;
}
