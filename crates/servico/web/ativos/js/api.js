// Cliente HTTP de /api/v1/* e /api/orq/* (C-11..C-25, S-44, W-13, W-14, PS-C2).
// O token Bearer opcional vive só nesta variável de módulo: nunca vai para
// localStorage, sessionStorage, URL nem console (W-13, TW-16).
let tokenEmMemoria = null;
let aoNaoAutenticado = () => {};
let aoErrApi = null;
let aoVersao;
export let versaoAtivos = '';

export function definirToken(t) {
  tokenEmMemoria = t ? String(t) : null;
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

export const RECUO_MS = Object.freeze([1000, 2000, 4000, 8000, 16000, 30000]);
const rec = {};
let falhas = 0;
let proximaEm = 0;
let esperando = 0;
let aoRec = () => {};
export function aoReconectando(fn) {
  aoRec = fn || (() => {});
}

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

export function novaChave() {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return 'w-' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}
export const RE_CHAVE = /^[A-Za-z0-9._:-]{16,128}$/;

export class ErroApi extends Error {
  constructor(status, erro, rede = false) {
    const msgServidor = erro && typeof erro.mensagem === 'string' && erro.mensagem.trim() ? erro.mensagem.trim() : '';
    super(msgServidor || (status ? `Falha de comunicação com o servidor (HTTP ${status}).` : 'Falha de comunicação com o servidor.'));
    this.status = status;
    this.mensagemServidor = msgServidor;
    this.codigo = (erro && erro.codigo) || (rede ? 'rede' : `http_${status}`);
    this.pode_repetir = erro && typeof erro.pode_repetir === 'boolean' ? erro.pode_repetir : rede || status >= 500 || status === 429;
    this.regra = erro && erro.regra;
    this.detalhes = erro && erro.detalhes;
    this.rede = rede;
    this.esperarS = null;
    this.doServidor = !!(erro && typeof erro === 'object' && typeof erro.codigo === 'string');
  }
}

export function mensagemAmigavel(e) {
  if (!(e instanceof ErroApi)) return 'Algo deu errado.';
  if (e.rede) return 'Sem conexão com o servidor. Confira a rede e tente de novo.';
  const base = e.mensagemServidor || (e.doServidor ? e.message : '');
  switch (e.status) {
    case 401: return 'Acesso requerido. Entre de novo para continuar.';
    case 403: return base || 'Você não tem permissão para este recurso ou área.';
    case 404: return base || 'Recurso, sessão ou nó não encontrado.';
    case 409: return base || 'Conflito: o estado mudou ou a impressão digital não confere.';
    case 413: return base || 'O conteúdo passa do limite aceito pelo servidor.';
    case 429: return (base || 'Muitas tentativas.') + (e.esperarS ? ` Aguarde ${e.esperarS} s.` : ' Aguarde um pouco.');
    case 501: return base || 'Recurso disponível após a integração da próxima onda no servidor.';
    case 502: return base || 'O servidor remoto ou túnel não respondeu (HTTP 502). Verifique se a máquina está ligada e acessível.';
    case 503: return e.codigo === 'no_desconectado' ? 'O nó está fora do ar agora. Seu texto foi mantido; tente de novo quando ele voltar.' : (base || 'Serviço temporariamente indisponível (HTTP 503).');
    case 504: return base || 'Tempo esgotado na resposta do servidor (HTTP 504). Tente novamente.';
    default: return base || e.message;
  }
}

export function ehIndisponivel(e) {
  return e instanceof ErroApi && (e.status === 404 || e.status === 501);
}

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
  const cab = cabecalhosAuth({ Accept: 'application/json', ...opcoes.cab });
  if (metodoNorm !== 'GET' && metodoNorm !== 'HEAD') cab['X-Nucleo-Acao'] = '1';
  if (corpo !== undefined) cab['Content-Type'] = 'application/json';
  if (chave) cab['Idempotency-Key'] = chave;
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
  if (resp.status === 304) return { status: 304 };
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
  return { status: resp.status, dados: dados || {}, etag: resp.headers.get('etag') };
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

export function qs(obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

let orqD;
async function lerOrq(url, sinal, inteiro) {
  if (orqD) return orqD.lerEstado(url, sinal, inteiro);
  const [r, m] = await Promise.all([chamar(url, { sinal }), import('./lazy/orq-delta.js').catch(() => null)]);
  return (orqD = m) ? m.guardarPrimeira(url, r) : r;
}

export const arqUrl = (area, rota, q) => `/api/v1/areas/${enc(area)}/arquivos/${rota}${q ? qs(q) : ''}`;

const apiBase = {
  atual: (sinal) => chamar('/api/v1/sessao-web/atual', { sinal }),
  sair: () => chamar('/api/v1/sessao-web/sair', { metodo: 'POST', corpo: {} }),
  areas: (incluirArquivadas = false, sinal) => chamar(`/api/v1/areas${qs({ incluir_arquivadas: incluirArquivadas ? 1 : '' })}`, { sinal }),
  definirAreaAtiva: (area, sinal) => chamar('/api/v1/sessao-web/area-ativa', { metodo: 'PUT', corpo: { area }, chave: novaChave(), sinal }),
  nos: (sinal) => chamar('/api/v1/nos', { sinal }),
  noEstado: (no, sinal) => chamar(`/api/v1/nos/${enc(no)}/estado`, { sinal }),
  pareamentos: (sinal) => chamar('/api/v1/nos/pareamentos', { sinal }),
  sessoes: (area, sinal, o = {}) => chamar(`/api/v1/sessoes${qs({ limite: (o && o.limite) || 100, area: area || '', cursor: (o && o.cursor) || '' })}`, { sinal }),
  sessao: (s, sinal) => chamar(`/api/v1/sessoes/${enc(s)}`, { sinal }),
  eventos: (s, desde, limite, sinal) => chamar(`/api/v1/sessoes/${enc(s)}/eventos?desde_evento=${desde}&limite=${limite}`, { sinal }),
  fila: (s, sinal) => chamar(`/api/v1/sessoes/${enc(s)}/fila`, { sinal }),
  permissoes: (area, sinal) => chamar(`/api/v1/permissoes${qs({ area })}`, { sinal }),
  urlArquivoConteudo: (a, caminho, no) => arqUrl(a, 'conteudo', no ? { caminho, no } : { caminho }),
  urlArquivoPrevia: (a, caminho) => arqUrl(a, 'previa', { caminho }),
  urlArquivoPdfPagina: (a, caminho, n, escala = '1.5') => arqUrl(a, `pdf/pagina/${enc(n)}`, { caminho, escala }),
  urlArquivoPdfOriginal: (a, caminho) => arqUrl(a, 'pdf/original', { caminho }),
  apps: (area, sinal) => chamar(`/api/v1/apps${qs({ area })}`, { sinal }),
  orqEstado: (area, aba, busca, sinal, inteiro) => lerOrq(`/api/orq/estado${qs({ area, aba, busca })}`, sinal, inteiro),
  orqDefinirArea: (area, sinal) => chamar('/api/orq/area', { metodo: 'POST', corpo: { area }, sinal }),
};

let promApiLazy = null;
let apiLazyCarregado = null;
export function garantirApiLazy() {
  if (apiLazyCarregado) return Promise.resolve(apiLazyCarregado);
  if (!promApiLazy) {
    promApiLazy = import('./lazy/api-lazy.js').then((m) => {
      apiLazyCarregado = m.apiLazy;
      for (const [k, v] of Object.entries(apiLazyCarregado)) {
        if (!(k in apiBase)) apiBase[k] = v;
      }
      return apiLazyCarregado;
    }, (e) => {
      promApiLazy = null;
      throw e;
    });
  }
  return promApiLazy;
}

const IGNORAR_PROXY = new Set(['then', 'toJSON', 'valueOf', 'toString', 'constructor']);
export const api = new Proxy(apiBase, {
  get(t, k, r) {
    if (k in t || typeof k !== 'string' || IGNORAR_PROXY.has(k)) return Reflect.get(t, k, r);
    return (...a) => garantirApiLazy().then((m) => {
      if (typeof m[k] !== 'function') throw new TypeError(`api.${k}`);
      return m[k](...a);
    });
  },
});
