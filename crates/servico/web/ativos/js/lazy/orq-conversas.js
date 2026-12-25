// "Limpar chats antigos" (#102844): conclui de uma vez os chats que ficaram para trás.
// POST /api/orq/conversas/concluir-lote. A prévia (`dry_run: true`) vem antes e nada é concluído sem a pessoa ver os
// números e clicar. Módulo lazy (0 bytes na Faixa 1), baixado só no clique; o estilo está em css/lazy/n3a-porti.css.
// CSP C-8 / Trusted Types: só h() e textContent.

import { h, botao, limpar } from '../dom.js';
import { chamar, cabecalhosAuth, novaChave, ErroApi, mensagemAmigavel } from '../api.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { estado, emitir } from '../estado.js';
import { revelarEm } from '../revelar.js';
import { txt, FMT_NUMERO } from '../util.js';

export const ROTA_LOTE = '/api/orq/conversas/concluir-lote';
const MAX_IDS = 500; // por pedido no modo "ids" (nucleo_rotas_api.rs MAX_IDS_CONCLUIR_LOTE)
const MAX_AMOSTRA = 50; // títulos por resposta (AMOSTRA_CONCLUIR_LOTE)
const SEM_ROTA = new Set([404, 405, 501]);

const num = (n) => FMT_NUMERO.format(n);
const chats = (n) => (n === 1 ? '1 chat' : `${num(n)} chats`);

/**
 * Pedido do lote, direto no fetch: enquanto o servidor não tem a rota (a tela pode subir antes dele), o 404 em `chamar`
 * faria o auto-erro.js abrir sozinho um chat para corrigir. Os outros erros vão para ele por `erro-tela`, e o 401
 * volta por `chamar`, que leva ao login.
 */
export async function pedirLote(corpo) {
  let resp;
  try {
    resp = await fetch(ROTA_LOTE, {
      method: 'POST',
      headers: cabecalhosAuth({ Accept: 'application/json', 'Content-Type': 'application/json', 'X-Nucleo-Acao': '1', 'Idempotency-Key': novaChave() }),
      body: JSON.stringify(corpo),
      credentials: 'same-origin',
      cache: 'no-store',
    });
  } catch {
    throw new ErroApi(0, null, true);
  }
  if (resp.status === 401) return (await chamar(ROTA_LOTE, { metodo: 'POST', corpo, chave: novaChave() })).dados;
  const dados = await resp.json().catch(() => null);
  if (resp.ok && dados && dados.ok !== false) return dados;
  const e = new ErroApi(resp.status, dados && dados.erro);
  if (!SEM_ROTA.has(resp.status)) emitir('erro-tela', { onde: 'Limpar chats antigos', caminho: ROTA_LOTE, metodo: 'POST', status: resp.status, erro: e });
  throw e;
}

const idsDe = (r) => (Array.isArray(r && r.ids) ? r.ids : []);
const amostraDe = (r) => (Array.isArray(r && r.amostra) ? r.amostra : []);

/**
 * Separa a prévia em grupos sem chat repetido. Só entra quem o servidor diz que está parado (mais de 24 h, sem dúvida
 * aberta, subida pendente nem mensagem agendada). `legadas` diz quais desses vieram do app antigo: as duas listas se
 * cruzam quase inteiras, e somar os totais contaria duas vezes. Quem está `esperando` anotou o que falta para seguir;
 * para o servidor isso não é pendência, então vai num grupo à parte, desmarcado.
 */
export function agruparPrevia({ legadas, parados, detalhes }) {
  const antigos = new Set(idsDe(legadas));
  const emParados = new Set(idsDe(parados));
  const recentes = [...detalhes].reverse();
  const grupo = (id, itens, extra) => ({ id, ids: itens.map((c) => c.id), amostra: itens, ...extra });
  return {
    grupos: [
      {
        id: 'antigos',
        ids: idsDe(parados).filter((id) => antigos.has(id)),
        amostra: amostraDe(legadas).filter((c) => emParados.has(c.id)),
        marcado: true,
        titulo: 'Do app antigo',
        nota: 'Vieram de antes do CorpPane ou ficaram sem sessão.',
      },
      grupo('parados', recentes.filter((c) => c.situacao !== 'esperando'), {
        marcado: true,
        titulo: 'Parados há mais de 24 h',
        nota: 'Sem dúvida aberta, subida pendente nem mensagem agendada.',
      }),
      grupo('esperando', recentes.filter((c) => c.situacao === 'esperando'), {
        marcado: false,
        titulo: 'Parados, mas esperando algo',
        nota: 'O agente anotou o que falta para seguir. Ao concluir, essa anotação some.',
      }),
    ].filter((g) => g.ids.length),
    fora: idsDe(legadas).filter((id) => !emParados.has(id)).length,
  };
}

async function buscarPrevia() {
  const [legadas, parados] = await Promise.all([
    pedirLote({ modo: 'legadas', dry_run: true }),
    pedirLote({ modo: 'zumbis_sem_pendencia', dry_run: true }),
  ]).catch((e) => {
    if (e instanceof ErroApi && SEM_ROTA.has(e.status)) e.semRota = true;
    throw e;
  });
  // título e situação vêm de 50 em 50, e a amostra dos parados sai tomada pelos do app antigo (ordem de id)
  const antigos = new Set(idsDe(legadas));
  const recentes = idsDe(parados).filter((id) => !antigos.has(id));
  const fatias = [];
  for (let i = 0; i < recentes.length; i += MAX_AMOSTRA) fatias.push(recentes.slice(i, i + MAX_AMOSTRA));
  const respostas = await Promise.all(fatias.map((ids) => pedirLote({ modo: 'ids', ids, dry_run: true })));
  return agruparPrevia({ legadas, parados, detalhes: respostas.flatMap(amostraDe) });
}

/** Conclui `ids` e devolve quantos o servidor concluiu. Quem voltou a andar com o diálogo aberto fica de fora. */
export async function concluirParados(ids) {
  const parados = new Set(idsDe(await pedirLote({ modo: 'zumbis_sem_pendencia', dry_run: true })));
  const alvo = ids.filter((id) => parados.has(id));
  let feitos = 0;
  for (let i = 0; i < alvo.length; i += MAX_IDS) {
    try {
      feitos += Number((await pedirLote({ modo: 'ids', ids: alvo.slice(i, i + MAX_IDS), dry_run: false })).concluidas) || 0;
    } catch (e) {
      e.feitos = feitos;
      throw e;
    }
  }
  return feitos;
}

function cartaoGrupo(g, aoMudar) {
  const caixa = h('input', { type: 'checkbox', checked: g.marcado, 'data-grupo': g.id });
  caixa.addEventListener('change', () => {
    g.marcado = caixa.checked;
    aoMudar();
  });
  return h('section.limpeza-grupo',
    h('label.limpeza-op', caixa, h('span.limpeza-tit', g.titulo), h('span.limpeza-qtd', num(g.ids.length))),
    h('p.apoio', g.nota),
    h('details.limpeza-lista',
      h('summary', 'Ver quais são'),
      h('ul', { tabindex: '0', 'aria-label': g.titulo }, g.amostra.map((c) => {
        const tit = h('span.limpeza-chat');
        revelarEm(tit, txt(c.titulo).trim() || 'Sem título');
        return h('li', tit, h('span.apoio.num', `#${c.id}`));
      })),
      g.amostra.length < g.ids.length ? h('p.apoio', `Mostrando ${num(g.amostra.length)} de ${num(g.ids.length)}.`) : null));
}

/** Abre a prévia. `aoConcluir` roda depois que o servidor conclui ao menos um chat, para a tela buscar listas e contadores. */
export function abrirLimpezaChats({ aoConcluir = () => {} } = {}) {
  let grupos = [];
  const miolo = h('div.limpeza');
  const btFechar = botao('Cancelar', {}, () => dlg.close());
  const btConcluir = botao('Concluir', { classe: 'primario', hidden: true, 'data-acao': 'limpeza-concluir' }, () => concluir());
  const dlg = abrirDialogo({ titulo: 'Limpar chats antigos', classe: 'limpeza-dlg', corpo: [miolo], rodape: [btFechar, btConcluir] });
  const escolhidos = () => grupos.filter((g) => g.marcado).flatMap((g) => g.ids);
  const contar = () => {
    const n = escolhidos().length;
    btConcluir.disabled = !n;
    btConcluir.textContent = n ? `Concluir ${chats(n)}` : 'Concluir';
  };

  async function mostrar(alerta = '') {
    btConcluir.hidden = true;
    const topo = alerta ? h('p.alerta', { role: 'alert' }, alerta) : null;
    limpar(miolo, topo, h('p.apoio', { role: 'status' }, 'Procurando chats antigos…'));
    let previa;
    try {
      previa = await buscarPrevia();
    } catch (e) {
      btFechar.textContent = 'Fechar';
      if (e.semRota) limpar(miolo, h('p', { 'data-limpeza': 'sem-rota' }, 'O servidor ainda não faz esta limpeza. Ela chega na próxima atualização do CorpPane.'));
      else limpar(miolo, topo, h('p.alerta', { role: 'alert' }, mensagemAmigavel(e)), botao('Tentar de novo', { classe: 'pequeno' }, () => mostrar()));
      return;
    }
    grupos = previa.grupos;
    btFechar.textContent = grupos.length ? 'Cancelar' : 'Fechar';
    const fora = previa.fora
      ? h('p.apoio', { 'data-limpeza': 'fora' }, `${chats(previa.fora)} do app antigo ${previa.fora === 1 ? 'fica de fora: tem mensagem agendada ou teve' : 'ficam de fora: têm mensagem agendada ou tiveram'} atividade nas últimas 24 h.`)
      : null;
    if (!grupos.length) {
      limpar(miolo, topo, h('p', { 'data-limpeza': 'vazio' }, 'Nenhum chat antigo para limpar.'), fora);
      return;
    }
    const variasAreas = estado.areas.filter((a) => !a.arquivada).length > 1; // o servidor não separa o lote por área
    limpar(miolo, topo,
      h('p.apoio', `As mensagens ficam guardadas, e o chat volta a abrir se alguém escrever nele.${variasAreas ? ' Vale para todas as tuas áreas.' : ''}`),
      grupos.map((g) => cartaoGrupo(g, contar)),
      fora);
    contar();
    btConcluir.hidden = false;
  }

  async function concluir() {
    const ids = escolhidos();
    for (const el of miolo.querySelectorAll('input')) el.disabled = true;
    btConcluir.disabled = true;
    btConcluir.textContent = 'Concluindo…';
    let feitos = 0;
    let erro = null;
    try {
      feitos = await concluirParados(ids);
    } catch (e) {
      feitos = e.feitos || 0;
      erro = e;
    }
    if (feitos) aoConcluir();
    if (erro) {
      const texto = `${feitos ? `Só ${chats(feitos)} ${feitos === 1 ? 'foi concluído' : 'foram concluídos'}. ` : ''}${mensagemAmigavel(erro)}`;
      if (dlg.isConnected) mostrar(texto);
      else avisar(texto, true);
      return;
    }
    avisar(feitos ? `${chats(feitos)} ${feitos === 1 ? 'concluído' : 'concluídos'}.` : 'Nenhum chat concluído: todos voltaram a andar.');
    dlg.close();
  }

  return mostrar();
}
