// N3-A · leituras e catch-up (M1-WIRE-2a, CM-25.3, CM-29/CM-30).
// POST /api/v1/leituras: aviso sem cursor; sessao/conversa/duvida/entrega/permissao com lido_ate "g1:<n>"
// (cursor monotônico; além do seq_atual → 409 leitura.cursor_adiantado, que aqui só é descartado).
// GET /api/v1/sincronizar/delta: eventos da própria pessoa, contagens do Por ti e leituras de outros
// aparelhos, para a tela se acertar depois de ficar offline ou suspensa (área e sessão seguem pelo SSE).

import { chamar, novaChave, enc, cabecalhosAuth } from '../api.js';
import { estado, ouvir } from '../estado.js';

export const TIPOS_LEITURA = ['aviso', 'sessao', 'conversa', 'duvida', 'entrega', 'permissao'];
export const RE_CURSOR = /^g1:(\d{1,19})$/;
const RE_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
export const LIMITE_DELTA = 500;
export const PAGINAS_DELTA = 5;

/** Número do cursor "g1:<n>" ou -1 se não for um cursor versionado. */
export function numCursor(c) {
  const m = typeof c === 'string' ? RE_CURSOR.exec(c) : null;
  return m ? Number(m[1]) : -1;
}

// último cursor mandado por recurso (só cresce): evita repetir a mesma leitura a cada render
const enviados = new Map();
export function esquecerLeituras() {
  enviados.clear();
}

// Sair (e 401): o main emite 'sessao-saindo' antes de fechar a conversa e de derrubar a sessão.
// A pessoa que está saindo não manda mais leitura (nem a do fechar a conversa) e as que estão em voo
// são abortadas antes do POST /sessao-web/sair: nada chega ao servidor depois dele e volta 401.
// A leitura não enviada se perde: é só uma dica (a próxima sessão marca de novo pelo cursor) e
// guardar dado da pessoa depois do sair iria contra o W-95. Só volta a mandar com outro estado.eu (novo entrar).
let saindoDe;
const emVoo = new Set();
export function podeLer() {
  return !!estado.eu && estado.eu !== saindoDe;
}
export function pararLeituras() {
  saindoDe = estado.eu;
  for (const c of [...emVoo]) c.abort();
  emVoo.clear();
}
ouvir('sessao-saindo', pararLeituras);
/** Roda `fn(sinal)` com um AbortController que o sair aborta. */
export async function comSinal(fn) {
  const c = new AbortController();
  emVoo.add(c);
  try {
    return await fn(c.signal);
  } finally {
    emVoo.delete(c);
  }
}
const abortado = (e) => !!e && e.name === 'AbortError';

/**
 * Marca um recurso como lido. Devolve true se mandou, false se não havia o que mandar.
 * Fora de aviso exige `lidoAte` "g1:<n>"; leitura atrasada (cursor menor que o já mandado) não sai.
 * `soUmaVez`: item visto (dúvida, entrega, permissão) vai uma vez só, mesmo com o cursor andando.
 * `cru`: fetch keepalive sem o tratamento de 401 (aba escondendo, conversa fechando, sair).
 */
export async function marcarLeitura(tipo, id, lidoAte, { soUmaVez = false, cru = false, forcar = false } = {}) {
  if (!podeLer() || !TIPOS_LEITURA.includes(tipo) || typeof id !== 'string' || !RE_ID.test(id)) return false;
  const chave = `${tipo}:${id}`;
  if (soUmaVez && !forcar && enviados.has(chave)) return false;
  const corpo = { recurso_tipo: tipo, recurso_id: id };
  if (tipo !== 'aviso') {
    const n = numCursor(lidoAte);
    if (n < 0 || (!forcar && n <= (enviados.get(chave) ?? -1))) return false;
    corpo.lido_ate = lidoAte;
    enviados.set(chave, Math.max(n, enviados.get(chave) ?? -1));
  }
  if (cru) {
    // ao esconder a aba ou sair da conversa: keepalive, sem o tratamento de 401 da tela (que pode estar saindo)
    try {
      await comSinal((signal) => fetch('/api/v1/leituras', {
        method: 'POST',
        headers: cabecalhosAuth({ 'Content-Type': 'application/json', Accept: 'application/json', 'X-Nucleo-Acao': '1', 'Idempotency-Key': novaChave() }),
        body: JSON.stringify(corpo),
        credentials: 'same-origin',
        cache: 'no-store',
        keepalive: true,
        signal,
      }));
    } catch {
      // só uma dica de leitura (abortada no sair também cai aqui)
    }
    return true;
  }
  try {
    await comSinal((sinal) => chamar('/api/v1/leituras', { metodo: 'POST', corpo, chave: novaChave(), sinal }));
    return true;
  } catch (e) {
    // abortada pelo sair: não é erro nem 401 (a sessão já está saindo)
    if (abortado(e)) return false;
    // cursor adiantado/inválido: a leitura é só uma dica, nada a mostrar; outra falha libera a repetição,
    // menos o teto por minuto: repetir a cada desenho do Por ti manteria o balde cheio
    if (!(e && (e.status === 429 || e.codigo === 'leitura.cursor_adiantado' || e.codigo === 'leitura.cursor_invalido'))) enviados.delete(chave);
    if (e && e.status === 401) throw e;
    return false;
  }
}

/**
 * Catch-up em uma ou mais viagens (até PAGINAS_DELTA páginas de LIMITE_DELTA).
 * Devolve { modo, motivo, seq_atual, eventos, contagens, leituras, versao_ativos, tem_mais }.
 */
export async function buscarDelta(desde, { limite = LIMITE_DELTA, paginas = PAGINAS_DELTA } = {}) {
  const tudo = { modo: 'delta', motivo: null, seq_atual: '', eventos: [], contagens: null, leituras: [], versao_ativos: '', tem_mais: false };
  let cursor = numCursor(desde) >= 0 ? desde : '';
  for (let i = 0; i < paginas; i++) {
    const q = `?limite=${limite}${cursor ? `&desde_seq=${enc(cursor)}` : ''}`;
    const { dados } = await chamar(`/api/v1/sincronizar/delta${q}`);
    if (dados.modo === 'ressincronizar') {
      tudo.modo = 'ressincronizar';
      tudo.motivo = typeof dados.motivo === 'string' ? dados.motivo : null;
    }
    if (Array.isArray(dados.eventos)) tudo.eventos.push(...dados.eventos.filter((x) => x && typeof x === 'object'));
    if (dados.contagens_por_ti && typeof dados.contagens_por_ti === 'object') tudo.contagens = dados.contagens_por_ti;
    if (Array.isArray(dados.leituras)) tudo.leituras = dados.leituras.filter((l) => l && typeof l.recurso_tipo === 'string' && typeof l.recurso_id === 'string');
    if (typeof dados.versao_ativos === 'string') tudo.versao_ativos = dados.versao_ativos;
    tudo.tem_mais = dados.tem_mais === true;
    const prox = typeof dados.seq_atual === 'string' && numCursor(dados.seq_atual) >= 0 ? dados.seq_atual : '';
    if (prox) tudo.seq_atual = prox;
    // ressincronizar não pagina: a tela relê tudo a partir do seq_atual
    if (tudo.modo === 'ressincronizar' || !tudo.tem_mais || !prox || prox === cursor) break;
    cursor = prox;
  }
  return tudo;
}
