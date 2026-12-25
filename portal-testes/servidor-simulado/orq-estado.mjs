// GET /api/orq/estado incremental (contrato da #2257), para o portal ser testado pelo mesmo caminho da
// produção. Porte de `resolver_estado_orq_incremental`, `construir_snapshot_estado_orq`,
// `montar_delta_estado_orq` (nucleo_estado.rs) e dos cabeçalhos de `get_estado` (nucleo_rotas_api.rs).
// A ordem da decisão é a de lá: If-None-Match igual → 304; ?versao= igual → `sem_mudancas`; versão
// conhecida e delta < 80% do inteiro → delta; senão, inteiro com `completo: true`; sem ?versao= → inteiro.

import { createHash } from 'node:crypto';

const COLECOES = new Set(['conversas', 'itens', 'entregas', 'duvidas']);
const ENVELOPE = new Set(['agora', 'versao', 'base_versao', 'delta', 'completo', 'sem_mudancas']);
const HISTORICO = 12;

const semWeak = (s) => s.trim().replace(/^W\//i, '');

/** Coleção só se todo item tem `id` inteiro e sem repetir; senão a lista inteira vai como seção. */
function colecao(lista) {
  const porId = new Map();
  for (const x of lista) {
    if (!x || !Number.isInteger(x.id) || porId.has(x.id)) return null;
    porId.set(x.id, { txt: JSON.stringify(x), valor: x });
  }
  return { ordem: [...porId.keys()], porId };
}

function fotografar(valor, agora) {
  const secoes = new Map();
  const colecoes = new Map();
  for (const [k, v] of Object.entries(valor)) {
    if (ENVELOPE.has(k)) continue;
    const col = COLECOES.has(k) && Array.isArray(v) ? colecao(v) : null;
    if (col) { colecoes.set(k, col); continue; }
    let conta = v;
    if (k === 'eu' && v && typeof v === 'object') {
      conta = { ...v };
      for (const c of ['criado_em', 'visto_em']) if (conta[c] === agora) delete conta[c];
    }
    secoes.set(k, { txt: JSON.stringify(conta) ?? 'null', valor: v });
  }
  const soma = createHash('sha256');
  for (const k of [...secoes.keys()].sort()) soma.update(`S:${k}:${secoes.get(k).txt}`);
  for (const k of [...colecoes.keys()].sort()) {
    soma.update(`C:${k}:`);
    for (const id of colecoes.get(k).ordem) soma.update(`${id}:${colecoes.get(k).porId.get(id).txt}`);
  }
  return { versao: `e1:${soma.digest('hex').slice(0, 16)}`, secoes, colecoes };
}

function inteiro(foto, agora, marcar) {
  const o = { agora, versao: foto.versao, ...(marcar ? { completo: true } : {}) };
  for (const [k, s] of foto.secoes) o[k] = s.valor;
  for (const [k, c] of foto.colecoes) o[k] = c.ordem.map((id) => c.porId.get(id).valor);
  return o;
}

export function montarDelta(ant, atual, agora) {
  const secoes = {};
  const removidas = [];
  const colecoes = {};
  for (const [k, s] of atual.secoes) if (!ant.secoes.has(k) || ant.secoes.get(k).txt !== s.txt) secoes[k] = s.valor;
  for (const k of ant.secoes.keys()) if (!atual.secoes.has(k) && !atual.colecoes.has(k)) removidas.push(k);
  for (const [nome, c] of atual.colecoes) {
    const a = ant.colecoes.get(nome);
    if (!a) { secoes[nome] = c.ordem.map((id) => c.porId.get(id).valor); continue; }
    const novos = c.ordem.filter((id) => !a.porId.has(id));
    const alterados = c.ordem.filter((id) => !a.porId.has(id) || a.porId.get(id).txt !== c.porId.get(id).txt).map((id) => c.porId.get(id).valor);
    const removidos = a.ordem.filter((id) => !c.porId.has(id));
    const simulada = [...a.ordem.filter((id) => c.porId.has(id)), ...novos];
    const mudouOrdem = simulada.length !== c.ordem.length || simulada.some((id, i) => id !== c.ordem[i]);
    if (!alterados.length && !removidos.length && !mudouOrdem) continue;
    colecoes[nome] = { ...(alterados.length ? { alterados } : {}), ...(removidos.length ? { removidos } : {}), ...(mudouOrdem ? { ordem: c.ordem } : {}) };
  }
  for (const k of ant.colecoes.keys()) if (!atual.colecoes.has(k) && !atual.secoes.has(k)) removidas.push(k);
  const vazio = !Object.keys(secoes).length && !removidas.length && !Object.keys(colecoes).length;
  return {
    versao: atual.versao, base_versao: ant.versao, agora, delta: true, sem_mudancas: vazio,
    ...(Object.keys(secoes).length ? { secoes } : {}),
    ...(removidas.length ? { secoes_removidas: removidas } : {}),
    ...(Object.keys(colecoes).length ? { colecoes } : {}),
  };
}

/** Um por servidor. `resolver` devolve `{ status, cab, corpo }` (corpo undefined no 304). */
export function criarEstadoIncremental() {
  const historico = new Map(); // chave → fotografias, a mais nova no fim
  return {
    esquecer: () => historico.clear(),
    resolver({ chave, valor, agora = Date.now(), ifNoneMatch, versao, modo }) {
      const foto = fotografar(valor, agora);
      const h = (historico.get(chave) || []).filter((f) => f.versao !== foto.versao);
      h.push(foto);
      while (h.length > HISTORICO) h.shift();
      historico.set(chave, h);
      const etag = `W/"${foto.versao}"`;
      const cab = { ETag: etag, 'X-Orq-Estado-Versao': foto.versao, 'Cache-Control': 'no-cache', Vary: 'Accept-Encoding' };
      if (ifNoneMatch && ifNoneMatch.split(',').some((t) => t.trim() === '*' || semWeak(t) === semWeak(etag))) return { status: 304, cab };
      const de = versao ? semWeak(versao).replace(/^"|"$/g, '').trim() : '';
      const sair = (corpo, eh) => ({ status: 200, corpo, cab: { ...cab, 'X-Orq-Estado-Modo': eh ? 'delta' : 'completo', 'X-Orq-Estado-Cache': 'miss' } });
      if (de && de === foto.versao) return sair({ versao: de, base_versao: de, agora, delta: true, sem_mudancas: true }, true);
      if (!de) return sair(inteiro(foto, agora, String(modo || '').trim().toLowerCase() === 'delta'), false);
      const ant = h.find((f) => f.versao === de);
      const todo = inteiro(foto, agora, true);
      if (ant) {
        const d = montarDelta(ant, foto, agora);
        const { completo: _, ...semMarca } = todo;
        if (Buffer.byteLength(JSON.stringify(d)) * 5 < Buffer.byteLength(JSON.stringify(semMarca)) * 4) return sair(d, true);
      }
      return sair(todo, false);
    },
    /** Rota inteira: lê a query e o If-None-Match de `req`; `json(res, status, corpo, cab)` é o de quem chama. */
    responder(req, res, json, pessoa, valor, cab304 = {}) {
      const q = new URL(req.url, 'http://x').searchParams;
      const chave = [pessoa, valor.area, q.get('aba') || '', q.get('busca') || ''].join('\0');
      const r = this.resolver({ chave, valor, agora: valor.agora, ifNoneMatch: req.headers['if-none-match'], versao: q.get('versao'), modo: q.get('modo') });
      if (r.status !== 304) return json(res, r.status, r.corpo, r.cab);
      res.writeHead(304, { ...cab304, ...r.cab });
      return res.end();
    },
  };
}
