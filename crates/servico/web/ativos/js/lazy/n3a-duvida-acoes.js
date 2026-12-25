// Ações executáveis inline em dúvidas (subidas, lotes e entregas citadas no texto/opções).
// Clicar na opção da dúvida ou nos botões do bloco vinculado executa a operação real no servidor
// e só responde a dúvida depois que a execução confirma — nunca fecha a dúvida em falso.
// Carregado sob demanda (0 B na Faixa 1). CSP C-8 / Trusted Types: só h(), textContent e revelarEm.

import { h, botao, limpar } from '../dom.js';
import { chamar, novaChave, mensagemAmigavel, enc } from '../api.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { estado, emitir, ouvir, podeEscrever } from '../estado.js';
import { txt } from '../util.js';
import { garantirCursorGlobal } from './n3a-duvida-permissoes.js';

const estadoLocalAcao = new Map();
let escutasLigadas = false;

function garantirEscutas() {
  if (escutasLigadas) return;
  escutasLigadas = true;
  ouvir('estado-limpo', () => estadoLocalAcao.clear());
  ouvir('area-trocada', () => estadoLocalAcao.clear());
}

const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';

function normalizarAscii(s) {
  return txt(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
}

function chaveItem(it) {
  return `${txt(it && it.tipo)}:${Number(it && it.id) || 0}`;
}

function estadoParaSelo(est) {
  switch (txt(est)) {
    case 'subindo': return { tom: 'marca', texto: 'Subindo' };
    case 'no_ar': return { tom: 'ok', texto: 'No ar' };
    case 'aprovada': return { tom: 'vez', texto: 'Aprovada' };
    case 'pronta': return { tom: 'vez', texto: 'Pronta' };
    case 'falhou': return { tom: 'erro', texto: 'Falhou' };
    case 'retirada': return { tom: 'neutro', texto: 'Retirada' };
    case 'expirado': return { tom: 'neutro', texto: 'Expirado' };
    case 'erro': return { tom: 'erro', texto: 'Erro' };
    default: return { tom: 'neutro', texto: txt(est, '—') };
  }
}

/**
 * Coleta as ações de subida vinculadas à dúvida `d` (`d.acoes_subidas` vindas do servidor),
 * mesclando o estado local já executado nesta sessão.
 */
export function coletarAcoesSubidasDaDuvida(d) {
  garantirEscutas();
  if (!d || typeof d !== 'object') return [];
  const bruto = Array.isArray(d.acoes_subidas) ? d.acoes_subidas : [];
  if (!bruto.length) return [];
  return bruto.filter((x) => x && x.tipo && Number(x.id) > 0).map((it) => {
    const loc = estadoLocalAcao.get(chaveItem(it));
    if (!loc) return it;
    return {
      ...it,
      estado: loc.estado || it.estado,
      lote: loc.loteId ?? it.lote,
      acoes: Array.isArray(loc.acoes) ? loc.acoes : [],
      _resumo: loc.resumo || '',
      _erro: loc.erro || '',
    };
  });
}

function itemTemAcao(it, nomes) {
  if (!it || it.pode_executar === false || it.nao_mexer || it.cautela) return false;
  const ac = Array.isArray(it.acoes) ? it.acoes : [];
  const lista = Array.isArray(nomes) ? nomes : [nomes];
  return lista.some((n) => ac.includes(n));
}

function textoOpcaoNegativa(norm) {
  return /\b(deixa|deixar|antes|investigar|nao\b|cancelar|manter|depois|aguardar|esperar|pausar|segurar)\b/.test(norm);
}

/**
 * Decide se clicar na opção `opTexto` de uma dúvida deve executar ações de subida reais
 * (ex.: "Vou mandar de novo na aba Subir", "Cliquei em Mandar subir nos dois", "Voltar lote").
 * Itens marcados com `cautela` ou `nao_mexer` nunca entram em execução automática de opção.
 */
export function resolverPlanoOpcaoDuvida(d, opTexto) {
  if (!souPessoa() || !podeEscrever()) return null;
  const itens = coletarAcoesSubidasDaDuvida(d);
  if (!itens.length) return null;
  const norm = normalizarAscii(opTexto).trim();
  if (!norm || textoOpcaoNegativa(norm)) return null;

  if (/\b(voltar\s+lote|devolver\s+lote|voltar\s+pra\s+fila|voltar\s+para\s+a?\s*fila)\b/.test(norm)) {
    const alvos = itens.filter((it) => itemTemAcao(it, 'voltar_lote'));
    return alvos.length ? { acao: 'voltar_lote', itens: alvos } : null;
  }

  if (/\b(retirar|dispensar)\b/.test(norm)) {
    const alvos = itens.filter((it) => itemTemAcao(it, 'retirar_entrega'));
    return alvos.length ? { acao: 'retirar_entrega', itens: alvos } : null;
  }

  if (/\b(mandar\s+subir|mandar\s+de\s+novo|subir\s+de\s+novo|subir\s+agora|reenviar|aprovar|pode\s+subir|mande\s+subir)\b/.test(norm)) {
    const alvos = itens.filter((it) => itemTemAcao(it, ['subir_entrega', 'mandar_lote']));
    return alvos.length ? { acao: 'subir', itens: alvos } : null;
  }

  return null;
}

/** Executa uma única ação de subida (entrega ou lote) usando as rotas reais do Orquestrador. */
export async function executarItemAcaoSubida(item, acao, { chamarImpl = chamar } = {}) {
  garantirEscutas();
  const id = Number(item && item.id) || 0;
  if (id <= 0) throw new Error('Item de subida sem identificador.');
  const k = chaveItem(item);

  if (acao === 'subir_entrega' || (acao === 'subir' && item.tipo === 'entrega' && Array.isArray(item.acoes) && item.acoes.includes('subir_entrega'))) {
    const sha = txt(item.sha).trim();
    const viaDona = txt(item.sobe) === 'dona' || Boolean(txt(item.migracao));
    if (viaDona) {
      const corpo = sha ? { sha_esperado: sha, commit_confirmado: sha } : {};
      await chamarImpl(`/api/orq/subidas/entregas/${enc(id)}/aprovar`, {
        metodo: 'POST',
        corpo,
        chave: novaChave(),
      });
      const resumo = `#${id} (${txt(item.produto, 'entrega')}) aprovada para subir pela conversa dona`;
      estadoLocalAcao.set(k, { estado: 'subindo', loteId: null, acoes: [], resumo, erro: '' });
      return { ok: true, id, tipo: item.tipo, loteId: 0, estado: 'subindo', resumo };
    }
    const corpo = { entregas: [id] };
    if (sha) {
      corpo.sha_esperado = { [id]: sha };
      corpo.commit_confirmado = sha;
    }
    const { dados: dApr } = await chamarImpl('/api/orq/subidas/lotes/aprovar', {
      metodo: 'POST',
      corpo,
      chave: novaChave(),
    });
    const loteId = Number(dApr && (dApr.lote_id ?? dApr.lote ?? dApr.id)) || 0;
    if (loteId > 0) {
      await chamarImpl(`/api/orq/subidas/lotes/${enc(loteId)}/mandar`, {
        metodo: 'POST',
        corpo: {},
        chave: novaChave(),
      });
    }
    const resumo = loteId > 0
      ? `#${id} (${txt(item.produto, 'entrega')}) enviada para subida (lote #${loteId})`
      : `#${id} (${txt(item.produto, 'entrega')}) aprovada para subida`;
    estadoLocalAcao.set(k, { estado: 'subindo', loteId: loteId || item.lote, acoes: [], resumo, erro: '' });
    return { ok: true, id, tipo: item.tipo, loteId, estado: 'subindo', resumo };
  }

  if (acao === 'mandar_lote' || (acao === 'subir' && (item.tipo === 'lote' || (Array.isArray(item.acoes) && item.acoes.includes('mandar_lote'))))) {
    const loteId = item.tipo === 'lote' ? id : (Number(item.lote) || 0);
    if (loteId <= 0) throw new Error(`Entrega #${id} sem lote associado para enviar.`);
    await chamarImpl(`/api/orq/subidas/lotes/${enc(loteId)}/mandar`, {
      metodo: 'POST',
      corpo: {},
      chave: novaChave(),
    });
    const resumo = `Lote #${loteId} (${txt(item.produto, 'produto')}) enviado para subida`;
    estadoLocalAcao.set(k, { estado: 'subindo', loteId, acoes: [], resumo, erro: '' });
    return { ok: true, id: loteId, tipo: 'lote', loteId, estado: 'subindo', resumo };
  }

  if (acao === 'voltar_lote') {
    const loteId = item.tipo === 'lote' ? id : (Number(item.lote) || 0);
    if (loteId <= 0) throw new Error(`Item #${id} sem lote associado para devolver.`);
    await chamarImpl(`/api/orq/subidas/lotes/${enc(loteId)}/voltar`, {
      metodo: 'POST',
      corpo: {},
      chave: novaChave(),
    });
    const resumo = `Lote #${loteId} (${txt(item.produto, 'produto')}) devolvido para a fila`;
    estadoLocalAcao.set(k, { estado: 'pronta', loteId: null, acoes: [], resumo, erro: '' });
    return { ok: true, id: loteId, tipo: 'lote', estado: 'pronta', resumo };
  }

  if (acao === 'retirar_entrega') {
    await chamarImpl(`/api/orq/subidas/entregas/${enc(id)}/retirar`, {
      metodo: 'POST',
      corpo: {},
      chave: novaChave(),
    });
    const resumo = `#${id} (${txt(item.produto, 'entrega')}) retirada da fila`;
    estadoLocalAcao.set(k, { estado: 'retirada', acoes: [], resumo, erro: '' });
    return { ok: true, id, tipo: 'entrega', estado: 'retirada', resumo };
  }

  throw new Error(`Ação de subida desconhecida: ${acao}`);
}

async function responderDuvidaComRecibo(d, texto, { preferirV1 = false, chamarImpl = chamar } = {}) {
  const id = txt(d && d.id).trim();
  if (!id || !texto) return false;
  if (preferirV1 && typeof d.resumo === 'string' && d.resumo) {
    const corpo = { texto, resumo: d.resumo, origem_entrada: 'app' };
    const cursor = await garantirCursorGlobal(chamarImpl);
    if (cursor) corpo.visto_ate_evento_id = cursor;
    await chamarImpl(`/api/v1/por-ti/duvidas/${enc(id)}/responder`, {
      metodo: 'POST',
      corpo,
      chave: novaChave(),
    });
    return true;
  }
  await chamarImpl(`/api/orq/duvidas/${enc(id)}/responder`, {
    metodo: 'POST',
    corpo: { resposta: texto },
    chave: novaChave(),
  });
  return true;
}

/**
 * Executa em sequência (um por vez) os itens do plano vinculado a uma opção ou botão de lote
 * da dúvida e, se todos concluírem sem falha, responde a dúvida com o recibo exato.
 */
export async function executarPlanoOpcaoDuvida(d, plano, opTexto, {
  preferirV1 = false,
  responderAoConcluir = true,
  chamarImpl = chamar,
} = {}) {
  if (!plano || !Array.isArray(plano.itens) || !plano.itens.length) {
    return { ok: false, duvidaRespondida: false, sucessos: [], falhas: ['Nenhuma ação executável disponível.'] };
  }
  const sucessos = [];
  const falhas = [];
  for (const it of plano.itens) {
    try {
      const r = await executarItemAcaoSubida(it, plano.acao, { chamarImpl });
      sucessos.push(r.resumo);
    } catch (e) {
      const msg = `${it.tipo === 'lote' ? `Lote #${it.id}` : `#${it.id}`}: ${mensagemAmigavel(e)}`;
      estadoLocalAcao.set(chaveItem(it), {
        estado: it.estado,
        acoes: Array.isArray(it.acoes) ? it.acoes : [],
        resumo: '',
        erro: mensagemAmigavel(e),
      });
      falhas.push(msg);
    }
  }

  emitir('orq-estado');
  emitir('contador');

  if (falhas.length > 0 || !sucessos.length) {
    return { ok: false, duvidaRespondida: false, sucessos, falhas };
  }

  const todos = coletarAcoesSubidasDaDuvida(d);
  const cautelas = todos
    .filter((x) => (x.cautela || x.nao_mexer) && !plano.itens.some((p) => p.tipo === x.tipo && p.id === x.id))
    .map((x) => (x.tipo === 'lote' ? `lote #${x.id}` : `#${x.id}`));
  const prefixo = txt(opTexto).trim() || 'Ações executadas pela dúvida';
  const notaCautela = cautelas.length ? ` Mantidos sem envio (cautela): ${cautelas.join(', ')}.` : '';
  const recibo = `${prefixo} — executado direto pela dúvida: ${sucessos.join('; ')}.${notaCautela}`;

  let duvidaRespondida = false;
  if (responderAoConcluir) {
    try {
      duvidaRespondida = await responderDuvidaComRecibo(d, recibo, { preferirV1, chamarImpl });
      if (duvidaRespondida) {
        d.respondida = true;
        d.estado = 'respondida';
        emitir('orq-estado');
        emitir('contador');
      }
    } catch (e) {
      falhas.push(`Ações executadas, mas falhou ao fechar a dúvida: ${mensagemAmigavel(e)}`);
      return { ok: false, duvidaRespondida: false, sucessos, falhas, recibo };
    }
  }
  return { ok: true, duvidaRespondida, sucessos, falhas: [], recibo };
}

function assinarAcoes(lista) {
  return JSON.stringify(lista.map((x) => [
    x.tipo, x.id, x.estado, x.lote || 0, x.cautela ? 1 : 0, x.nao_mexer ? 1 : 0,
    x.pode_executar ? 1 : 0, (x.acoes || []).join(','), x._resumo || '', x._erro || '',
  ]));
}

function cartaoAcaoSubida(it, d, ctx, redesenhar) {
  const selo = estadoParaSelo(it.estado);
  const titulo = it.tipo === 'lote'
    ? `Lote #${it.id}${it.produto ? ` · ${it.produto}` : ''}`
    : `#${it.id}${it.produto ? ` · ${it.produto}` : ''}`;
  const shaCurto = txt(it.sha).slice(0, 10);
  const detalhes = [];
  if (it.branch) detalhes.push(txt(it.branch));
  if (shaCurto) detalhes.push(shaCurto);
  if (it.tipo === 'lote' && Array.isArray(it.entregas) && it.entregas.length) {
    detalhes.push(`entregas ${it.entregas.map((e) => `#${e.id}`).join(', ')}`);
  }
  const erroEl = h('p.alerta', { role: 'alert', hidden: !it._erro }, txt(it._erro));
  const resEl = it._resumo ? h('p.perm-nota', { role: 'status' }, it._resumo) : null;
  const acoesDisp = Array.isArray(it.acoes) ? it.acoes : [];
  const pode = souPessoa() && podeEscrever() && it.pode_executar !== false && !it.nao_mexer;
  const bts = [];
  let ocupado = false;

  const rodar = async (acao) => {
    if (ocupado) return;
    ocupado = true;
    erroEl.hidden = true;
    for (const b of bts) b.disabled = true;
    try {
      const r = await executarItemAcaoSubida(it, acao);
      avisar(r.resumo);
      emitir('orq-estado');
      emitir('contador');
      redesenhar();
      if (typeof ctx.aoMudar === 'function') ctx.aoMudar();
    } catch (e) {
      const msg = mensagemAmigavel(e);
      erroEl.textContent = msg;
      erroEl.hidden = false;
      avisar(msg, true);
      for (const b of bts) b.disabled = false;
    } finally {
      ocupado = false;
    }
  };

  if (pode && acoesDisp.includes('subir_entrega')) {
    bts.push(botao('Mandar subir', {
      classe: it.cautela ? 'pequeno' : 'primario pequeno',
      'data-acao': 'duvida-subida-exec',
      'data-subida-acao': 'subir_entrega',
      'data-subida-id': String(it.id),
    }, () => rodar('subir_entrega')));
  }
  if (pode && acoesDisp.includes('mandar_lote')) {
    bts.push(botao('Mandar subir lote', {
      classe: it.cautela ? 'pequeno' : 'primario pequeno',
      'data-acao': 'duvida-subida-exec',
      'data-subida-acao': 'mandar_lote',
      'data-subida-id': String(it.tipo === 'lote' ? it.id : (it.lote || it.id)),
    }, () => rodar('mandar_lote')));
  }
  if (pode && acoesDisp.includes('voltar_lote')) {
    bts.push(botao('Voltar lote', {
      classe: 'pequeno',
      'data-acao': 'duvida-subida-exec',
      'data-subida-acao': 'voltar_lote',
      'data-subida-id': String(it.tipo === 'lote' ? it.id : (it.lote || it.id)),
    }, () => rodar('voltar_lote')));
  }
  if (pode && acoesDisp.includes('retirar_entrega')) {
    bts.push(botao('Retirar', {
      classe: 'fantasma pequeno',
      'data-acao': 'duvida-subida-exec',
      'data-subida-acao': 'retirar_entrega',
      'data-subida-id': String(it.id),
    }, () => rodar('retirar_entrega')));
  }

  const titEl = h('strong');
  revelarEm(titEl, titulo);

  return h('div.n3a-duv-perm.n3a-duv-subida', {
    'data-duvida-subida': `${it.tipo}:${it.id}`,
    'data-duvida-subida-estado': txt(it.estado),
    'data-duvida-subida-cautela': it.cautela ? '1' : '0',
  },
    h('div.n3a-duv-perm-cab',
      titEl,
      h(`span.selo.${selo.tom}`, selo.texto),
      it.cautela ? h('span.selo.vez', it.nao_mexer ? 'Não mexer' : 'Cautela') : null,
      detalhes.length ? h('span.apoio.mono', detalhes.join(' · ')) : null),
    it.motivo_cautela ? h('p.apoio.n3a-duv-perm-desc', it.motivo_cautela) : null,
    resEl,
    bts.length ? h('div.acoes.n3a-duv-perm-acoes', bts) : null,
    erroEl);
}

/**
 * Monta ou atualiza o bloco `.n3a-duv-acoes-subidas` dentro de um cartão de dúvida (`article.duvida`),
 * oferecendo ações 1-clique por item e um botão de lote seguro para as recomendadas.
 */
export function sincronizarAcoesNaDuvida(art, d, ctx = {}) {
  if (!art || typeof art.querySelector !== 'function' || !d) return 0;
  const lista = coletarAcoesSubidasDaDuvida(d);
  let slot = art.querySelector('.n3a-duv-acoes-subidas');
  if (!lista.length) {
    if (slot) slot.remove();
    return 0;
  }
  const assin = assinarAcoes(lista);
  if (slot && slot.getAttribute('data-n3a-subidas-assin') === assin) return lista.length;
  if (!slot) {
    slot = h('section.n3a-duv-perms.n3a-duv-acoes-subidas', {
      'aria-label': 'Ações de subida vinculadas a esta dúvida',
      'data-n3a-acoes-subidas': '1',
    });
    const ancora = art.querySelector('.n3a-duv-perms:not(.n3a-duv-acoes-subidas)')
      || art.querySelector('.duv-contexto')
      || art.querySelector('.duv-pergunta')
      || art.querySelector('.perm-cab');
    if (ancora && typeof ancora.after === 'function') ancora.after(slot);
    else art.append(slot);
  }
  slot.setAttribute('data-n3a-subidas-assin', assin);

  const redesenhar = () => {
    slot.removeAttribute('data-n3a-subidas-assin');
    sincronizarAcoesNaDuvida(art, d, ctx);
  };

  const recomendadas = lista.filter((it) => itemTemAcao(it, ['subir_entrega', 'mandar_lote']));
  const btLote = (souPessoa() && podeEscrever() && recomendadas.length >= 1)
    ? botao(
      recomendadas.length === 1
        ? `Mandar subir ${recomendadas[0].tipo === 'lote' ? `lote #${recomendadas[0].id}` : `#${recomendadas[0].id}`} e responder`
        : `Mandar subir recomendadas (${recomendadas.length}) e responder`,
      { classe: 'primario pequeno', 'data-acao': 'duvida-subidas-todas' },
      async (ev) => {
        const bt = ev && ev.currentTarget;
        if (bt) bt.disabled = true;
        const r = await executarPlanoOpcaoDuvida(
          d,
          { acao: 'subir', itens: recomendadas },
          'Mandar subir recomendadas',
          { preferirV1: Boolean(ctx.preferirV1) },
        );
        if (r.ok) {
          avisar(`${r.sucessos.length} ação(ões) executada(s) e dúvida respondida.`);
          if (typeof ctx.aoDuvidaRespondida === 'function') ctx.aoDuvidaRespondida();
        } else {
          avisar(r.falhas[0] || 'Alguma ação falhou; confira os detalhes no cartão.', true);
          redesenhar();
        }
      },
    )
    : null;

  limpar(slot,
    h('div.n3a-duv-subidas-cab',
      h('div.n3a-duv-perms-tit', lista.length === 1 ? 'Subida vinculada a esta dúvida' : `Subidas vinculadas (${lista.length})`),
      btLote),
    ...lista.map((it) => cartaoAcaoSubida(it, d, ctx, redesenhar)));
  return lista.length;
}
