// Cliente HTTP de /api/v1/* e /api/orq/* (C-11..C-25, S-44, W-13, W-14, PS-C2).
// O token Bearer opcional vive só nesta variável de módulo: nunca vai para
// localStorage, sessionStorage, URL nem console (W-13, TW-16).

let tokenEmMemoria = null;
let aoNaoAutenticado = () => {};
let aoErrApi = null;
let aoVersao;
export let versaoAtivos = '';
// Cache em memória de ETag somente para GET /api/orq/estado (limpo ao deslogar ou em 401).
const cacheEtagEstado = new Map();
const MAX_CACHE_ETAG_ESTADO = 16;

export function definirToken(t) {
  tokenEmMemoria = t ? String(t) : null;
  if (!tokenEmMemoria) cacheEtagEstado.clear();
}
export function temToken() {
  return tokenEmMemoria !== null;
}
export function aoReceber401(fn) {
  aoNaoAutenticado = fn;
}
export function aoErroApi(fn) {
  aoErrApi = fn || null;
}
export const aoVersaoAtivos = (fn) => ((aoVersao = fn) ? versaoAtivos && aoVersao(versaoAtivos) : (versaoAtivos = ''));
export const ehErroImportModulo = (e) => /dynamically imported module|Importing a module script failed/i.test(e?.message || e);

// : leitura (GET/HEAD) com falha passageira repete com recuo 1..30 s (jitter 20%), um recuo
// só para todas; `aoReconectando` liga o aviso. Mutação não repete; 503 S-44 do servidor é erro.
export const RECUO_MS = Object.freeze([1000, 2000, 4000, 8000, 16000, 30000]);
const rec = {};
let falhas = 0;
let proximaEm = 0;
let esperando = 0;
let aoRec = () => {};
export function aoReconectando(fn) {
  aoRec = fn || (() => {});
}
/** Testes: troca recuo, jitter e prazo total (padrão 10 min). */
export function definirReconexao({ recuoMs = RECUO_MS, jitter = 0.2, prazoMs = 6e5 } = {}) {
  Object.assign(rec, { recuoMs, jitter, prazoMs });
  falhas = proximaEm = 0;
}
definirReconexao();
export const reconectando = () => esperando > 0;
export const ehFalhaPassageira = (e) => e instanceof ErroApi
  && (e.rede || e.status === 502 || e.status === 504 || (e.status === 503 && (!e.doServidor || e.codigo === 'servico.iniciando')));

const abortado = () => new DOMException('Aborted', 'AbortError');
const esperarMs = (ms, sinal) => new Promise((ok, falha) => {
  if (sinal?.aborted) return falha(abortado());
  const sair = () => { clearTimeout(t); falha(abortado()); };
  const t = setTimeout(() => { sinal?.removeEventListener('abort', sair); ok(); }, ms);
  sinal?.addEventListener('abort', sair, { once: true });
});

export function cabecalhosAuth(extra = {}) {
  const c = { ...extra };
  if (tokenEmMemoria) c.Authorization = `Bearer ${tokenEmMemoria}`;
  return c;
}

/** Chave de idempotência: 32 caracteres hex (dentro de [A-Za-z0-9._:-], 16..128). */
export function novaChave() {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return 'w-' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}
export const RE_CHAVE = /^[A-Za-z0-9._:-]{16,128}$/;

/** Erro de API no formato único S-44. */
export class ErroApi extends Error {
  constructor(status, erro, rede = false) {
    super((erro && erro.mensagem) || 'Falha de comunicação com o servidor.');
    this.status = status;
    this.codigo = (erro && erro.codigo) || (rede ? 'rede' : `http_${status}`);
    this.pode_repetir = erro && typeof erro.pode_repetir === 'boolean' ? erro.pode_repetir : rede || status >= 500 || status === 429;
    this.regra = erro && erro.regra;
    this.detalhes = erro && erro.detalhes;
    this.rede = rede;
    this.esperarS = null;
    this.doServidor = !!(erro && typeof erro === 'object' && typeof erro.codigo === 'string');
  }
}

/** Mensagem amigável por status (W-27), preferindo `erro.mensagem` do servidor. */
export function mensagemAmigavel(e) {
  if (!(e instanceof ErroApi)) return 'Algo deu errado.';
  if (e.rede) return 'Sem conexão com o servidor. Confira a rede e tente de novo.';
  const base = e.message;
  switch (e.status) {
    case 401: return 'Acesso requerido. Entre de novo para continuar.';
    case 403: return base || 'Você não tem permissão para este recurso ou área.';
    case 404: return base || 'Recurso, sessão ou nó não encontrado.';
    case 409: return base || 'Conflito: o estado mudou ou a impressão digital não confere.';
    case 413: return base || 'O conteúdo passa do limite aceito pelo servidor.';
    case 429: return (base || 'Muitas tentativas.') + (e.esperarS ? ` Aguarde ${e.esperarS} s.` : ' Aguarde um pouco.');
    case 501: return base || 'Recurso disponível após a integração da próxima onda no servidor.';
    case 503: return e.codigo === 'no_desconectado' ? 'O nó está fora do ar agora. Seu texto foi mantido; tente de novo quando ele voltar.' : base;
    default: return base;
  }
}

export function ehIndisponivel(e) {
  return e instanceof ErroApi && (e.status === 404 || e.status === 501);
}

/**
 * Chamada JSON. `opcoes`: { metodo, corpo, chave (Idempotency-Key), sinal }.
 * Devolve { status, dados }. Lança ErroApi em erro HTTP/rede. GET/HEAD repete falha passageira.
 */
export async function chamar(caminho, opcoes = {}) {
  if (!/^(GET|HEAD)$/i.test(opcoes.metodo || 'GET')) return chamarEscrita(caminho, opcoes);
  const inicio = Date.now();
  let avisou = false;
  try {
    for (;;) {
      try {
        const r = await chamarUmaVez(caminho, opcoes);
        falhas = proximaEm = 0;
        return r;
      } catch (e) {
        if (opcoes.sinal?.aborted || !ehFalhaPassageira(e) || Date.now() - inicio >= rec.prazoMs) throw e;
        if (!avisou) {
          avisou = true;
          if (++esperando === 1) aoRec(true);
        }
        const agora = Date.now();
        if (agora >= proximaEm) {
          const r = rec.recuoMs;
          const base = Math.min(Math.max(r[Math.min(falhas++, r.length - 1)], (e.esperarS || 0) * 1e3), r[r.length - 1]);
          proximaEm = agora + base + Math.floor(base * rec.jitter * Math.random());
        }
        await esperarMs(proximaEm - agora, opcoes.sinal);
      }
    }
  } finally {
    if (avisou && --esperando === 0) aoRec(false);
  }
}

// : escrita com chave que bateu no teto por minuto com espera de até 5 s repete uma vez, com a mesma chave
async function chamarEscrita(caminho, opcoes) {
  try {
    return await chamarUmaVez(caminho, opcoes);
  } catch (e) {
    if (!(e instanceof ErroApi) || e.status !== 429 || !opcoes.chave || !(e.esperarS > 0) || e.esperarS > 5) throw e;
    await esperarMs(e.esperarS * 1e3, opcoes.sinal);
    return chamarUmaVez(caminho, opcoes);
  }
}

async function chamarUmaVez(caminho, opcoes) {
  const { metodo = 'GET', corpo, chave, sinal } = opcoes;
  const metodoNorm = String(metodo || 'GET').toUpperCase();
  const cab = cabecalhosAuth({ Accept: 'application/json' });
  if (metodoNorm !== 'GET' && metodoNorm !== 'HEAD') cab['X-Nucleo-Acao'] = '1';
  if (corpo !== undefined) cab['Content-Type'] = 'application/json';
  if (chave) cab['Idempotency-Key'] = chave;
  const usaEtagEstado = metodoNorm === 'GET' && typeof caminho === 'string' && caminho.startsWith('/api/orq/estado');
  const emCache = usaEtagEstado ? cacheEtagEstado.get(caminho) : null;
  if (emCache && emCache.etag) cab['If-None-Match'] = emCache.etag;
  let resp;
  try {
    resp = await fetch(caminho, {
      method: metodo,
      headers: cab,
      body: corpo === undefined ? undefined : typeof corpo === 'string' ? corpo : JSON.stringify(corpo),
      credentials: 'same-origin',
      cache: 'no-store',
      signal: sinal,
    });
  } catch (e) {
    if (e && e.name === 'AbortError') throw e;
    throw new ErroApi(0, null, true);
  }
  const va = resp.headers.get('x-versao-ativos');
  if (va && (versaoAtivos = va)) aoVersao?.(va);
  if (resp.status === 304 && emCache) {
    return { status: 200, dados: emCache.dados };
  }
  let dados = null;
  const tipo = resp.headers.get('content-type') || '';
  if (tipo.includes('application/json')) {
    try {
      dados = await resp.json();
    } catch {
      dados = null;
    }
  }
  if (resp.status === 401) {
    cacheEtagEstado.clear();
    const e = new ErroApi(401, dados && dados.erro);
    if (!/\/sessao-web\/(entrar|atual|dois-passos\/verificar)$/.test(caminho)) aoNaoAutenticado(e);
    throw e;
  }
  if (!resp.ok || (dados && dados.ok === false)) {
    const e = new ErroApi(resp.status, dados && dados.erro);
    const ra = resp.headers.get('retry-after');
    if (ra && /^\d+$/.test(ra)) e.esperarS = Number(ra);
    if (aoErrApi) { try { aoErrApi({ caminho, metodo: metodoNorm, status: resp.status, erro: e }); } catch {} }
    throw e;
  }
  if (usaEtagEstado && dados && typeof dados === 'object') {
    const et = resp.headers.get('etag');
    if (et) {
      if (cacheEtagEstado.size >= MAX_CACHE_ETAG_ESTADO && !cacheEtagEstado.has(caminho)) {
        const primeiro = cacheEtagEstado.keys().next().value;
        if (primeiro !== undefined) cacheEtagEstado.delete(primeiro);
      }
      cacheEtagEstado.set(caminho, { etag: et, dados });
    }
  }
  return { status: resp.status, dados: dados || {} };
}

export class Intencao {
  constructor() {
    this.chave = novaChave();
    this.emVoo = false;
    this.concluida = false;
  }
  async executar(caminho, opcoes = {}) {
    if (this.emVoo) return null;
    if (this.concluida) this.chave = novaChave();
    this.emVoo = true;
    try {
      const r = await chamar(caminho, { ...opcoes, chave: this.chave });
      this.concluida = true;
      return r;
    } catch (e) {
      if (!(e instanceof ErroApi && e.rede)) this.concluida = true;
      throw e;
    } finally {
      this.emVoo = false;
    }
  }
}

export const enc = encodeURIComponent;

const ehObjeto = (x) => !!x && typeof x === 'object' && !Array.isArray(x);

export function resultadoDe(dados) {
  if (ehObjeto(dados) && ehObjeto(dados.resultado)) return dados.resultado;
  return ehObjeto(dados) ? dados : {};
}

export function retratoDe(dados) {
  if (ehObjeto(dados) && ehObjeto(dados.sessao)) return dados.sessao;
  return ehObjeto(dados) ? dados : null;
}

export function noEstadoDe(dados) {
  if (ehObjeto(dados) && ehObjeto(dados.resultado)) return dados.resultado;
  if (ehObjeto(dados) && ehObjeto(dados.no_estado)) return dados.no_estado;
  return null;
}

function qs(obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

const arqUrl = (area, rota, q) => `/api/v1/areas/${enc(area)}/arquivos/${rota}${q ? qs(q) : ''}`;

export const api = {
  // Sessão web & Áreas (/api/v1/*)
  atual: (sinal) => chamar('/api/v1/sessao-web/atual', { sinal }),
  entrar: (pessoa, senha) => chamar('/api/v1/sessao-web/entrar', { metodo: 'POST', corpo: { pessoa, senha } }),
  sair: () => chamar('/api/v1/sessao-web/sair', { metodo: 'POST', corpo: {} }),
  areas: (incluirArquivadas = false, sinal) => chamar(`/api/v1/areas${qs({ incluir_arquivadas: incluirArquivadas ? 1 : '' })}`, { sinal }),
  definirAreaAtiva: (area, sinal) => chamar('/api/v1/sessao-web/area-ativa', { metodo: 'PUT', corpo: { area }, chave: novaChave(), sinal }),
  criarArea: (corpo) => chamar('/api/v1/areas', { metodo: 'POST', corpo, chave: novaChave() }),
  atualizarArea: (id, corpo) => chamar(`/api/v1/areas/${enc(id)}`, { metodo: 'PATCH', corpo, chave: novaChave() }),
  arquivarArea: (id) => chamar(`/api/v1/areas/${enc(id)}/arquivar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  desarquivarArea: (id) => chamar(`/api/v1/areas/${enc(id)}/desarquivar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),

  // Nós, sessões & permissões (/api/v1/*)
  nos: (sinal) => chamar('/api/v1/nos', { sinal }),
  noEstado: (no, sinal) => chamar(`/api/v1/nos/${enc(no)}/estado`, { sinal }),
  sondar: (no, agente) => chamar(`/api/v1/nos/${enc(no)}/sondar`, { metodo: 'POST', corpo: { agente }, chave: novaChave() }),
  autorizados: (no, autorizados) => chamar(`/api/v1/nos/${enc(no)}/autorizados`, { metodo: 'PUT', corpo: { autorizados }, chave: novaChave() }),
  revogar: (no) => chamar(`/api/v1/nos/${enc(no)}/revogar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  gerarPareamento: (sinal) => chamar('/api/v1/nos/pareamento', { metodo: 'POST', corpo: {}, chave: novaChave(), sinal }),
  pareamentos: (sinal) => chamar('/api/v1/nos/pareamentos', { sinal }),
  confirmarPareamento: (id, impressao_digital) => chamar(`/api/v1/nos/pareamentos/${enc(id)}/confirmar`, { metodo: 'POST', corpo: { impressao_digital }, chave: novaChave() }),
  recusarPareamento: (id) => chamar(`/api/v1/nos/pareamentos/${enc(id)}/recusar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  sessoes: (area, sinal) => chamar(`/api/v1/sessoes${qs({ limite: 200, area: area || '' })}`, { sinal }),
  sessao: (s, sinal) => chamar(`/api/v1/sessoes/${enc(s)}`, { sinal }),
  eventos: (s, desde, limite, sinal) => chamar(`/api/v1/sessoes/${enc(s)}/eventos?desde_evento=${desde}&limite=${limite}`, { sinal }),
  saidaDe: (s, chamada, sinal) => chamar(`/api/v1/sessoes/${enc(s)}/eventos?desde_evento=0&limite=1&saida_de=${enc(chamada)}`, { sinal }),
  fila: (s, sinal) => chamar(`/api/v1/sessoes/${enc(s)}/fila`, { sinal }),
  soltarFila: (s) => chamar(`/api/v1/sessoes/${enc(s)}/fila/soltar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  permissoes: (area, sinal) => chamar(`/api/v1/permissoes${qs({ area })}`, { sinal }),

  // Arquivos VPS & Apps
  arquivosArvore: (a, caminho = '', o = {}, s) => {
    const ehOpc = o && typeof o === 'object' && !('aborted' in o);
    const q = { caminho, profundidade: (ehOpc && o.profundidade) || 1 };
    if (ehOpc && o.ocultos !== undefined) q.ocultos = o.ocultos ? 1 : 0;
    if (ehOpc && o.cursor) q.cursor = o.cursor;
    if (ehOpc && o.limite) q.limite = o.limite;
    return chamar(arqUrl(a, 'arvore', q), { sinal: ehOpc ? s : o });
  },
  arquivosBuscar: (a, q, limite = 50, sinal) => chamar(arqUrl(a, 'buscar', { q, limite }), { sinal }),
  arquivosTexto: (a, caminho, sinal) => chamar(arqUrl(a, 'texto', { caminho }), { sinal }),
  arquivosPdfMeta: (a, caminho, sinal) => chamar(arqUrl(a, 'pdf/meta', { caminho }), { sinal }),
  arquivosSalvar: (a, corpo, sinal) => chamar(arqUrl(a, 'conteudo'), { metodo: 'PUT', corpo, chave: novaChave(), sinal }),
  arquivosCriar: (a, corpo, sinal) => chamar(arqUrl(a, 'criar'), { metodo: 'POST', corpo, chave: novaChave(), sinal }),
  arquivosRenomear: (a, corpo, sinal) => chamar(arqUrl(a, 'renomear'), { metodo: 'POST', corpo, chave: novaChave(), sinal }),
  arquivosApagar: (a, caminho, o = {}, sinal) => chamar(arqUrl(a, 'item', { caminho, recursivo: o && o.recursivo ? 1 : 0 }), {
    metodo: 'DELETE',
    corpo: o && (o.recursivo || o.confirmacao || o.confirmacao_execucao)
      ? { caminho, recursivo: !!o.recursivo, confirmacao: o.confirmacao !== false, ...(o.confirmacao_execucao ? { confirmacao_execucao: true } : {}) }
      : undefined,
    chave: novaChave(),
    sinal,
  }),
  arquivosVersoes: (a, caminho, { limite = 20, sha = '' } = {}, sinal) => chamar(arqUrl(a, 'versoes', { caminho, limite, sha }), { sinal }),
  urlArquivoConteudo: (a, caminho) => arqUrl(a, 'conteudo', { caminho }),
  urlArquivoPrevia: (a, caminho) => arqUrl(a, 'previa', { caminho }),
  urlArquivoPdfPagina: (a, caminho, n, escala = '1.5') => arqUrl(a, `pdf/pagina/${enc(n)}`, { caminho, escala }),
  urlArquivoPdfOriginal: (a, caminho) => arqUrl(a, 'pdf/original', { caminho }),
  apps: (area, sinal) => chamar(`/api/v1/apps${qs({ area })}`, { sinal }),
  appsFixados: (fixados) => chamar('/api/v1/apps/fixados', { metodo: 'PUT', corpo: { fixados }, chave: novaChave() }),

  // Orquestração (/api/orq/*)
  orqEstado: (area, aba = '', busca = '', sinal) => chamar(`/api/orq/estado${qs({ area, aba, busca })}`, { sinal }),
  orqDefinirArea: (area, sinal) => chamar('/api/orq/area', { metodo: 'POST', corpo: { area }, sinal }),
  orqCriarItem: (corpo) => chamar('/api/orq/itens', { metodo: 'POST', corpo, chave: novaChave() }),
  orqResponderDuvida: (id, corpo) => chamar(`/api/orq/duvidas/${enc(id)}/responder`, { metodo: 'POST', corpo, chave: novaChave() }),
  orqReabrirDuvida: (id) => chamar(`/api/orq/duvidas/${enc(id)}/reabrir`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  orqDescartarDuvida: (id) => chamar(`/api/orq/duvidas/${enc(id)}/descartar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  orqAprovarEntrega: (id, corpo = {}) => chamar(`/api/orq/subidas/entregas/${enc(id)}/aprovar`, { metodo: 'POST', corpo, chave: novaChave() }),
  orqAprovarLote: (corpo) => chamar('/api/orq/subidas/lotes/aprovar', { metodo: 'POST', corpo, chave: novaChave() }),
  orqMandarLote: (id) => chamar(`/api/orq/subidas/lotes/${enc(id)}/mandar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  orqVoltarLote: (id) => chamar(`/api/orq/subidas/lotes/${enc(id)}/voltar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  orqFiscal: (sinal) => chamar('/api/orq/subidas/fiscal', { sinal }),
  orqEquipe: (sinal) => chamar('/api/orq/equipe', { sinal }),
  orqMemorias: (consulta = '', sinal) => chamar(`/api/orq/memorias${qs({ consulta })}`, { sinal }),
  orqSalvarMemoria: (corpo) => chamar('/api/orq/memorias', { metodo: 'POST', corpo, chave: novaChave() }),
  orqTarefas: (area, sinal) => chamar(`/api/orq/tarefas${qs({ area })}`, { sinal }),
  orqTarefaGasto: (id, area, sinal) => chamar(`/api/orq/tarefas/${enc(id)}/gasto${qs({ area })}`, { sinal }),
  orqGasto: (area, sinal) => chamar(`/api/orq/gasto${qs({ area })}`, { sinal }),
  orqCriarTarefa: (corpo) => chamar('/api/orq/tarefas', { metodo: 'POST', corpo, chave: novaChave() }),
  orqAgendados: (area, sinal) => chamar(`/api/orq/agendados${qs({ area })}`, { sinal }),
  orqCriarAgendado: (corpo) => chamar('/api/orq/agendados', { metodo: 'POST', corpo, chave: novaChave() }),
  orqApagarAgendado: (id) => chamar(`/api/orq/agendados/${enc(id)}`, { metodo: 'DELETE', chave: novaChave() }),
  orqRotinasSo: (area, sinal) => chamar(`/api/orq/rotinas-so${qs({ area })}`, { sinal }),
  orqAprovarRotinaSo: (id, corpo = {}) => chamar(`/api/orq/rotinas-so/${enc(id)}/aprovar`, { metodo: 'POST', corpo, chave: novaChave() }),
  orqRecusarRotinaSo: (id, corpo = {}) => chamar(`/api/orq/rotinas-so/${enc(id)}/recusar`, { metodo: 'POST', corpo, chave: novaChave() }),
  orqEventos: (sinal) => chamar('/api/orq/eventos', { sinal }),
  orqWebhookFontes: (sinal) => chamar('/api/orq/webhooks/fontes', { sinal }),
  orqWebhookEntregas: (sinal) => chamar('/api/orq/webhooks/entregas', { sinal }),
  orqGatilhoRegras: (sinal) => chamar('/api/orq/gatilhos/regras', { sinal }),
  orqDrive: (pasta = '', sinal) => chamar(`/api/orq/drive${qs({ pasta })}`, { sinal }),
  orqDrivePasta: (corpo) => chamar('/api/orq/drive/pasta', { metodo: 'POST', corpo, chave: novaChave() }),
  orqWikiProjetos: (sinal) => chamar('/api/orq/wiki/projetos', { sinal }),
  orqWikiPaginas: (projeto = '', q = '', sinal) => chamar(`/api/orq/wiki/paginas${qs({ projeto, q })}`, { sinal }),
  orqConectores: (sinal) => chamar('/api/orq/conectores', { sinal }),
  orqChromeSessoes: (sinal) => chamar('/api/orq/chrome/sessoes', { sinal }),
  orqNuvemChaves: (sinal) => chamar('/api/orq/nuvem/chaves', { sinal }),
};
