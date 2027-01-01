// Leitura incremental de GET /api/orq/estado (Tarefa 8).
//
// Cada combinação (area, aba, busca) é uma URL; de cada uma fica a última `versao` e a cópia fiel
// do que o servidor mandou. A leitura seguinte da MESMA combinação vai com `If-None-Match` e
// `?versao=…&modo=delta` e volta de um destes jeitos: 304 ou `sem_mudancas` (nada a fazer), só o
// que mudou (`delta: true`) ou o estado inteiro. Servidor antigo, sem `versao`, segue por ETag e
// troca o estado inteiro. Área trocada, saída e 401 esquecem tudo; erro e dessincronia, só a combinação.
//
// `base` nunca sai daqui: as telas escrevem no objeto que recebem (dúvida respondida, ajuste salvo),
// e uma marca dessas na base ficaria para sempre, porque o delta só repete o que mudou no servidor.
// Elas recebem `vista`, uma cópia; sem mudança a vista é a mesma, e quem desenha pode parar ali.

import { chamar, enc, ErroApi } from '../api.js';
import { ouvir } from '../estado.js';

const MAX_COMBINACOES = 8;
const guardados = new Map(); // url → { versao, etag, base, vista, pedido }
let geracao = 0;
let pedidos = 0;

const ehObjeto = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const raso = (x) => (ehObjeto(x) ? { ...x } : x);

/** Cópia de dois níveis: seções e itens das coleções. O que está mais fundo ninguém altera. */
function vistaDe(base) {
  const v = {};
  for (const [k, x] of Object.entries(base)) v[k] = Array.isArray(x) ? x.map(raso) : raso(x);
  return v;
}

/** Esquece as versões; resposta que ainda estava a caminho é entregue a quem pediu e não fica guardada. */
export function esquecerEstados() {
  geracao += 1;
  guardados.clear();
}
ouvir('area-trocada', esquecerEstados);
ouvir('estado-limpo', esquecerEstados);

/**
 * Espelho de `aplicar_delta_estado_orq` (nucleo_estado.rs): devolve o estado novo sem mexer em
 * `base`, ou null se o delta não casa com ela (id que não existe aqui, ordem que não fecha).
 */
export function aplicarDelta(base, d) {
  const novo = { ...base, versao: d.versao, agora: d.agora ?? base.agora };
  Object.assign(novo, d.secoes);
  for (const k of d.secoes_removidas || []) delete novo[k];
  for (const [nome, { alterados = [], removidos = [], ordem }] of Object.entries(d.colecoes || {})) {
    // Map guarda a posição de quem já estava e põe os novos no fim: é a ordem do contrato sem `ordem`.
    const porId = new Map((novo[nome] || []).map((x) => [x.id, x]));
    for (const id of removidos) if (!porId.delete(id)) return null;
    for (const x of alterados) porId.set(x.id, x);
    novo[nome] = ordem ? ordem.map((id) => porId.get(id)) : [...porId.values()];
    if (ordem && (ordem.length !== porId.size || new Set(ordem).size !== porId.size || novo[nome].includes(undefined))) return null;
  }
  return novo;
}

/** O que guardar depois da resposta; null = ela não serve com o que há aqui (buscar inteiro). */
function receber(g, { status, dados, etag }) {
  if (status === 304) {
    if (g) g.mudou = new Set();
    return g;
  }
  if (dados.delta !== true || dados.completo === true) {
    delete dados.completo;
    const versao = typeof dados.versao === 'string' ? dados.versao : '';
    const mudou = new Set(Object.keys(dados).filter((k) => k !== 'versao' && k !== 'agora' && k !== 'delta' && k !== 'completo'));
    return { versao, etag: versao ? `W/"${versao}"` : etag, base: dados, vista: vistaDe(dados), mudou };
  }
  if (!g || !g.versao || dados.base_versao !== g.versao || typeof dados.versao !== 'string') return null;
  if (dados.sem_mudancas === true && dados.versao === g.versao) {
    g.base = { ...g.base, agora: dados.agora };
    g.vista.agora = dados.agora;
    g.mudou = new Set();
    return g;
  }
  let base = null;
  try { base = aplicarDelta(g.base, dados); } catch { /* corpo torto: vale como dessincronia */ }
  if (!base) return null;
  const mudou = new Set();
  for (const k of Object.keys(dados.secoes || {})) mudou.add(k);
  for (const k of dados.secoes_removidas || []) mudou.add(k);
  for (const k of Object.keys(dados.colecoes || {})) mudou.add(k);
  return { versao: base.versao, etag: `W/"${base.versao}"`, base, vista: vistaDe(base), mudou };
}

/** Guarda e entrega. Resposta que chega depois de outra pedida mais tarde não desfaz a mais nova. */
function entregar(url, novo, pedido, ger) {
  const atual = guardados.get(url);
  if (ger !== geracao) return { status: 200, dados: novo.vista, mudou: novo.mudou || new Set() };
  if (atual && atual.pedido > pedido) return { status: 200, dados: atual.vista, mudou: atual.mudou || new Set() };
  novo.pedido = pedido;
  guardados.delete(url);
  guardados.set(url, novo);
  if (guardados.size > MAX_COMBINACOES) guardados.delete(guardados.keys().next().value);
  return { status: 200, dados: novo.vista, mudou: novo.mudou || new Set() };
}

const semBase = () => new ErroApi(0, { codigo: 'estado.delta_sem_base', mensagem: 'O servidor respondeu só a diferença de um estado que não foi pedido.' });

/** Primeira leitura da página: `api.js` pediu o estado inteiro enquanto este módulo carregava. */
export function guardarPrimeira(url, r) {
  const novo = receber(null, r);
  if (!novo) throw semBase();
  return entregar(url, novo, 0, geracao);
}

/**
 * Lê o estado e devolve `{ status, dados }` com ele sempre inteiro. `inteiro` ignora o que está
 * guardado (conferência antes de aprovar uma subida: nada de estado remontado aqui).
 */
export async function lerEstado(url, sinal, inteiro = false) {
  const ger = geracao;
  const pedido = ++pedidos;
  let g = inteiro ? undefined : guardados.get(url);
  for (;;) {
    let novo = null;
    try {
      const alvo = g?.versao ? `${url}${url.includes('?') ? '&' : '?'}versao=${enc(g.versao)}&modo=delta` : url;
      novo = receber(g, await chamar(alvo, { sinal, cab: g?.etag ? { 'If-None-Match': g.etag } : {} }));
    } catch (e) {
      if (e?.name === 'AbortError') throw e;
      if (g && guardados.get(url) === g) guardados.delete(url);
      // Só o pedido incremental pode ter esses dois por culpa dele; o resto (403, 429, 503) é do servidor.
      if (!g?.versao || (e.status !== 400 && e.status !== 500)) throw e;
    }
    if (novo) return entregar(url, novo, pedido, ger);
    if (!g) throw semBase();
    if (guardados.get(url) === g) guardados.delete(url);
    g = undefined; // busca o estado inteiro, uma vez só
  }
}
