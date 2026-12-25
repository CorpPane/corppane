// Despacho automático de agente para corrigir erros acionáveis do CorpPane
// (falhas HTTP de API, blocos de erro de tela e exceções JS não tratadas, menos as
// lançadas por extensões do navegador), com deduplicação, cooldown, teto de rajada/sessão,
// disjuntor anti-loop, redação de segredos e sanitização M-73.
// Módulo lazy (0 bytes na Faixa 1, C-33). CSP C-8 / Trusted Types / W-95.

import { chamar, aoErroApi, ErroApi, novaChave, versaoAtivos as versaoAtivosServidor, ehErroImportModulo } from '../api.js';
import { areaAtual, ehSoApps, logado, ouvir, emitir, podeEscrever } from '../estado.js';
import { avisar } from '../dialogos.js';
import { textoLimpoParaPedido } from './pedir-ia.js';

export const COOLDOWN_MS = 15 * 60 * 1000;
export const JANELA_RAJADA_MS = 5 * 60 * 1000;
export const TETO_RAJADA = 3;
export const TETO_SESSAO = 10;
export const DISJUNTOR_MS = 5 * 60 * 1000;

const PREFIXOS_IGNORADOS = ['/api/orq/itens', '/sessao-web/', '/api/v1/auth/', '/saude'];
const CODIGOS_TRANSITORIOS = new Set([
  'no_desconectado',
  'servidor.desligando',
  'servico.iniciando',
]);
// Recursos opcionais ainda não configurados na instalação (não são bug nem pedem agente).
const CODIGOS_NAO_CONFIGURADOS = new Set([
  'atualizacao.nao_configurada',
  'voz.motor_nao_configurado',
  'hospedagem.nao_configurada',
  'versoes.sync_nao_configurado',
  'backup.nao_configurado',
  'proxy.desabilitado_no_pc',
  'ajudante.nao_configurado',
]);
const RE_CODIGO_NAO_CONFIGURADO = /(?:^|\.)nao_configurad[ao]$/i;
const CODIGOS_SUBSISTEMA = new Set([
  'terminal.desabilitado',
  'navegador.desabilitado',
  'ferramenta.nao_implementada',
  'sem_ajudante',
]);
const CODIGOS_ENTRADA = new Set(['pedido.invalido', 'contrato.campo_invalido']);
const RE_ENTRADA_BUG = /unknown field|JSON inv[áa]lido|missing field/i;
const RE_JS_IGNORADO = /ResizeObserver loop|^Script error\.?$/i;
// Scripts de extensão do navegador que rodam dentro da página (carteira cripto, bloqueador,
// tradutor): `chrome-extension://` (Chrome, Edge, Brave, Opera), `moz-extension://` (Firefox),
// `safari-web-extension://` e `webkit-masked-url://` (o Safari mascara a URL da extensão na pilha),
// `ms-browser-extension://` (Edge antigo) e os internos `chrome://` e `resource://`.
const RE_URL_EXTENSAO = /^(?:[a-z]+-)*extension:\/\/|^(?:webkit-masked-url|chrome|resource):\/\//i;
const RE_URL = /[a-z][a-z0-9+.-]*:\/\/[^\s()]+/i;
// Quadro do Firefox e do Safari: `função@url:linha:coluna`, `@url…` ou só `url…`.
const RE_QUADRO_URL = /^(?:[^@]*@)?([a-z][a-z0-9+.-]*:\/\/[^\s()]+)/i;
const CODIGO_ABA_DESATUALIZADA = 'auto_erro.cliente_desatualizado';

const CANAL_NOME = 'corppane.auto-erro';
const vistos = new Map();
const vistosCurto = new Map();
const emVoo = new Set();
let timestamps = [];
let totalSessao = 0;
let pausadoAte = 0;
let abaDesatualizada = false;
let ligado = false;
let soltarBus = [];
let ouvinteErrWin = null;
let ouvinteRejWin = null;
let canal = null;

const normVersao = (v) => (typeof v === 'string' ? v.trim().replace(/^v/i, '').toLowerCase() : '');

/** Extrai o segmento `<versao>` de `/ativos/<versao>/...` (vazio em casca nativa/file://). */
export function versaoAtivosDaAba(url = import.meta.url) {
  const m = /\/ativos\/v?([0-9a-f]{6,64})\//i.exec(String(url || ''));
  return m ? m[1].toLowerCase() : '';
}

/** Remove query string e normaliza UUIDs, ids e hashes para deduplicação. */
export function normalizarCaminho(caminho) {
  const bruto = String(caminho || '').split('?')[0].split('#')[0].trim();
  if (!bruto) return '';
  return bruto
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, ':id')
    .replace(/\bct_[0-9a-f]+\b/gi, ':id')
    .replace(/\btrm_[A-Za-z0-9_-]+\b/g, ':id')
    .replace(/\bno-[A-Za-z0-9_-]+\b/g, ':id')
    .replace(/\/[0-9a-f]{12,}(?=\/|$)/gi, '/:id')
    .replace(/\/\d+(?=\/|$)/g, '/:id');
}

/** Redige tokens/segredos conhecidos antes de montar o prompt. */
export function redigirSegredos(valor) {
  return String(valor ?? '')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDIGIDO]')
    .replace(/\bsk-[A-Za-z0-9_-]{12,}\b/g, '[REDIGIDO]')
    .replace(/\bgh[pousr]_[A-Za-z0-9]{12,}\b/g, '[REDIGIDO]')
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[REDIGIDO]')
    .replace(/\b(password|senha|token|secret|api_key)=([A-Za-z0-9._~+/=-]+)/gi, '$1=[REDIGIDO]');
}

function dadosErro(info = {}) {
  const e = info.erro;
  const ehApi = e instanceof ErroApi || (e && typeof e === 'object' && typeof e.status === 'number' && typeof e.codigo === 'string');
  const status = Number(info.status || (e && e.status) || 0);
  const codigo = String(info.codigo || (e && e.codigo) || '');
  const mensagem = String(info.mensagem || (e && (e.message || e.mensagem)) || '');
  const caminho = String(info.caminho || '').split('?')[0].split('#')[0];
  const metodo = String(info.metodo || '').toUpperCase();
  const stack = String(info.stack || (e && e.stack) || '');
  const arquivo = String(info.arquivo || '');
  const rede = !!(e && e.rede === true);
  const abortado = !!(e && e.name === 'AbortError');
  return { ehApi, status, codigo, mensagem, caminho, metodo, stack, arquivo, rede, abortado };
}

/**
 * URL do primeiro quadro da pilha que tem URL: o script onde o erro foi lançado. Pula a linha
 * da mensagem (V8) e os quadros nativos (`Object.defineProperty (<anonymous>)`, `[native code]`).
 */
export function urlOrigemDaPilha(stack) {
  const linhas = String(stack || '').split('\n').map((l) => l.trim()).filter(Boolean);
  const v8 = linhas.some((l) => /^at\s/.test(l));
  for (const l of linhas) {
    if (v8) {
      if (!/^at\s/.test(l)) continue;
      const m = RE_URL.exec(l);
      if (m) return m[0];
    } else {
      const m = RE_QUADRO_URL.exec(l);
      if (m) return m[1];
    }
  }
  return '';
}

/**
 * O erro JS veio de um script de extensão do navegador (ex.: duas carteiras cripto disputando
 * `window.ethereum`): não é do CorpPane e não há o que corrigir aqui. Vale o arquivo do evento
 * `error` e o primeiro quadro com URL da pilha; quando há os dois, os dois têm de ser de extensão.
 * Erro lançado no nosso código continua acionável mesmo que uma extensão apareça mais abaixo na pilha.
 */
export function origemEhExtensao(arquivo, stack) {
  const origens = [String(arquivo || '').trim(), urlOrigemDaPilha(stack)].filter(Boolean);
  return origens.length > 0 && origens.every((u) => RE_URL_EXTENSAO.test(u));
}

/** Decide se o erro merece despacho automático para um agente corrigir. */
export function erroEhAcionavel(info) {
  if (!info || typeof info !== 'object') return false;
  const tipo = info.tipo || 'tela';
  const d = dadosErro(info);
  if (d.abortado || d.rede) return false;

  if (tipo === 'api' || tipo === 'tela') {
    if (d.status === 401 || d.status === 403 || d.status === 429) return false;
    if (tipo === 'api' && d.status === 0) return false;
    if (d.caminho && PREFIXOS_IGNORADOS.some((p) => d.caminho.startsWith(p))) return false;
    if (d.status === 503 && CODIGOS_TRANSITORIOS.has(d.codigo)) return false;
    if (d.codigo && (CODIGOS_NAO_CONFIGURADOS.has(d.codigo) || RE_CODIGO_NAO_CONFIGURADO.test(d.codigo))) return false;
    if (ehErroImportModulo(d.mensagem)) return false;
    if (d.status >= 500) return true;
    if (d.status === 404 && d.codigo === 'recurso.nao_encontrado') return true;
    if ((d.status === 400 || d.status === 422) && (CODIGOS_ENTRADA.has(d.codigo) || RE_ENTRADA_BUG.test(d.mensagem))) return true;
    if (CODIGOS_SUBSISTEMA.has(d.codigo)) return true;
    return false;
  }

  if (tipo === 'js') {
    if (d.ehApi) return false;
    const msg = d.mensagem.trim();
    if (!msg) return false;
    if (RE_JS_IGNORADO.test(msg)) return false;
    if (ehErroImportModulo(msg)) return false;
    if (origemEhExtensao(d.arquivo, d.stack)) return false;
    return true;
  }

  return false;
}

/** Assinatura normalizada para deduplicar e aplicar cooldown. */
export function assinaturaErro(info) {
  const tipo = info && info.tipo ? info.tipo : 'tela';
  const d = dadosErro(info || {});
  const rota = normalizarCaminho(d.caminho);
  const msgNorm = redigirSegredos(d.mensagem).replace(/\s+/g, ' ').trim().slice(0, 120).toLowerCase();
  if (tipo === 'api' || tipo === 'tela') {
    const alvo = rota || msgNorm || normalizarCaminho(info && info.onde);
    return `http:${d.status}:${d.codigo}:${alvo}`;
  }
  return `js:${msgNorm}`;
}

/** Chave curta (status, codigo, mensagem) para evitar disparo duplo entre api.js e blocoErro*. */
function assinaturaCurta(info) {
  const d = dadosErro(info || {});
  if (!d.status && !d.codigo) return '';
  const msgNorm = redigirSegredos(d.mensagem).replace(/\s+/g, ' ').trim().slice(0, 100).toLowerCase();
  return msgNorm ? `curto:${d.status}:${d.codigo}:${msgNorm}` : '';
}

/** Monta o prompt sanitizado (M-73 + redação de segredos) para enviar em /api/orq/itens. */
export function montarPromptAutoErro(info) {
  const tipo = info && info.tipo ? info.tipo : 'tela';
  const d = dadosErro(info || {});
  const areaObj = areaAtual();
  const area = areaObj && areaObj.id ? textoLimpoParaPedido(areaObj.id, 40) : 'trabalho';
  const rotaPagina = typeof location !== 'undefined' && location.pathname
    ? textoLimpoParaPedido(location.pathname, 120)
    : '';
  const endpoint = d.caminho ? textoLimpoParaPedido(redigirSegredos(d.caminho), 160) : '';
  const onde = info && info.onde ? textoLimpoParaPedido(redigirSegredos(info.onde), 100) : '';
  const msg = textoLimpoParaPedido(redigirSegredos(d.mensagem || 'erro sem detalhes'), 300);
  const cod = d.codigo ? textoLimpoParaPedido(d.codigo, 80) : '';
  const stackCurta = tipo === 'js' && d.stack
    ? textoLimpoParaPedido(redigirSegredos(d.stack.split('\n').slice(0, 6).join('\n')), 420)
    : '';

  const linhas = [
    '[Auto-correção CorpPane] Erro detectado automaticamente na interface.',
    `Área: ${area}${rotaPagina ? ` · Página: ${rotaPagina}` : ''} · Origem: ${tipo}`,
  ];
  if (endpoint) linhas.push(`Endpoint: ${d.metodo ? `${d.metodo} ` : ''}${endpoint}`);
  else if (onde) linhas.push(`Onde: ${onde}`);
  if (d.status || cod) {
    linhas.push(`Detalhes: ${[d.status ? `HTTP ${d.status}` : '', cod ? `código ${cod}` : ''].filter(Boolean).join(' · ')}`);
  }
  linhas.push(`Mensagem: ${msg}`);
  if (stackCurta) linhas.push(`Stack:\n${stackCurta}`);
  linhas.push('Investigue a causa raiz, corrija com testes e prepare a entrega para revisão.');
  return linhas.join('\n');
}

function limparEstado() {
  vistos.clear();
  vistosCurto.clear();
  emVoo.clear();
  timestamps = [];
  totalSessao = 0;
  pausadoAte = 0;
  abaDesatualizada = false;
}

/** W-95: limpa caches/contadores ao sair ou receber 401. */
export function zerarAutoErro() {
  limparEstado();
}

function registrarVisto(assin, curta, em) {
  const prev = vistos.get(assin) || 0;
  if (em > prev) vistos.set(assin, em);
  if (curta) {
    const prevC = vistosCurto.get(curta) || 0;
    if (em > prevC) vistosCurto.set(curta, em);
  }
}

function anunciarVisto(assin, curta, em, canalOpt) {
  const c = canalOpt || canal;
  if (!c || typeof c.postMessage !== 'function') return;
  try {
    c.postMessage({ tipo: 'visto', assin, curta, em });
  } catch {}
}

function emCooldown(assin, curta, agora) {
  const ant = vistos.get(assin);
  if (ant && agora - ant < COOLDOWN_MS) return true;
  if (curta) {
    const antCurta = vistosCurto.get(curta);
    if (antCurta && agora - antCurta < COOLDOWN_MS) return true;
  }
  return false;
}

async function comTravaEntreAbas(chave, locksOpt, fn) {
  const locks = locksOpt !== undefined
    ? locksOpt
    : (typeof navigator !== 'undefined' && navigator && navigator.locks && typeof navigator.locks.request === 'function'
      ? navigator.locks
      : null);
  if (!locks) return fn(true);
  let resultado = null;
  let executou = false;
  try {
    await locks.request(`corppane.auto-erro:${chave.slice(0, 96)}`, { ifAvailable: true }, async (trava) => {
      executou = true;
      resultado = await fn(!!trava);
    });
    return resultado;
  } catch {
    if (executou) return resultado;
    return fn(true);
  }
}

/**
 * Avalia e despacha um pedido em `POST /api/orq/itens` se o erro for acionável
 * e passar pelas travas anti-loop, deduplicação (inclusive entre abas), rajada e teto da sessão.
 */
export async function despacharErroAuto(info, opcoes = {}) {
  const agora = typeof opcoes.agora === 'number' ? opcoes.agora : Date.now();
  const pode = opcoes.podeDespachar
    ? opcoes.podeDespachar()
    : (logado() && podeEscrever() && !ehSoApps());
  if (!pode) return { despachado: false, motivo: 'sem_permissao' };
  const msgBruta = info && (info.mensagem || (info.erro && info.erro.message));
  if (ehErroImportModulo(msgBruta)) {
    emitir('modulo-lazy', (info && info.erro) || msgBruta);
    return { despachado: false, motivo: 'nao_acionavel' };
  }
  if (!erroEhAcionavel(info)) return { despachado: false, motivo: 'nao_acionavel' };
  if (abaDesatualizada) return { despachado: false, motivo: 'aba_desatualizada' };
  const vLocal = normVersao(typeof opcoes.versaoLocal === 'string' ? opcoes.versaoLocal : versaoAtivosDaAba());
  const vSrv = normVersao(typeof opcoes.versaoServidor === 'string' ? opcoes.versaoServidor : versaoAtivosServidor);
  if (vLocal && vSrv && vLocal !== vSrv) {
    abaDesatualizada = true;
    emitir('modulo-lazy', (info && info.erro) || null);
    return { despachado: false, motivo: 'aba_desatualizada' };
  }
  if (agora < pausadoAte) return { despachado: false, motivo: 'disjuntor' };
  if (totalSessao >= TETO_SESSAO) return { despachado: false, motivo: 'teto_sessao' };

  timestamps = timestamps.filter((t) => agora - t < JANELA_RAJADA_MS);
  if (timestamps.length >= TETO_RAJADA) return { despachado: false, motivo: 'rajada' };

  const assin = assinaturaErro(info);
  const curta = assinaturaCurta(info);
  if (emCooldown(assin, curta, agora)) return { despachado: false, motivo: 'cooldown' };
  if (emVoo.has(assin) || (curta && emVoo.has(curta))) {
    return { despachado: false, motivo: 'em_voo' };
  }

  emVoo.add(assin);
  if (curta) emVoo.add(curta);
  try {
    return await comTravaEntreAbas(assin, opcoes.locks, async (ganhou) => {
      if (!ganhou) return { despachado: false, motivo: 'outra_aba' };
      if (emCooldown(assin, curta, agora)) return { despachado: false, motivo: 'cooldown' };
      try {
        const enviar = opcoes.chamarFn || chamar;
        const notificar = opcoes.avisarFn || avisar;
        const areaObj = areaAtual();
        const area = (opcoes.area) || (areaObj && areaObj.id) || 'trabalho';
        const texto = montarPromptAutoErro(info);
        const resp = await enviar('/api/orq/itens', {
          metodo: 'POST',
          corpo: { texto, area },
          chave: novaChave(),
        });
        registrarVisto(assin, curta, agora);
        anunciarVisto(assin, curta, agora, opcoes.canal);
        timestamps.push(agora);
        totalSessao += 1;
        const id = resp && resp.dados && resp.dados.id ? resp.dados.id : '';
        try {
          notificar(`Erro detectado — agente despachado automaticamente para corrigir${id ? ` (pedido #${id})` : ''}.`);
        } catch {}
        return { despachado: true, id, assinatura: assin };
      } catch (e) {
        if (e && e.codigo === CODIGO_ABA_DESATUALIZADA) {
          abaDesatualizada = true;
          emitir('modulo-lazy', e);
          try {
            (opcoes.avisarFn || avisar)('Esta aba está numa versão antiga. Recarregue a página para continuar.');
          } catch {}
          return { despachado: false, motivo: 'aba_desatualizada' };
        }
        pausadoAte = agora + DISJUNTOR_MS;
        return { despachado: false, motivo: 'falha_envio' };
      }
    });
  } finally {
    emVoo.delete(assin);
    if (curta) emVoo.delete(curta);
  }
}

/** Liga os ganchos globais de erro (idempotente). */
export function ligarAutoErro() {
  if (ligado) return;
  ligado = true;
  aoErroApi((ev) => {
    despacharErroAuto({
      tipo: 'api',
      caminho: ev.caminho,
      metodo: ev.metodo,
      status: ev.status,
      erro: ev.erro,
    });
  });
  soltarBus = [
    ouvir('erro-tela', (ev) => {
      despacharErroAuto({ tipo: 'tela', ...(ev || {}) });
    }),
    ouvir('sessao-saindo', zerarAutoErro),
  ];
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    ouvinteErrWin = (ev) => {
      const err = ev && ev.error;
      const mensagem = (ev && ev.message) || (err && err.message) || '';
      if (ehErroImportModulo(mensagem)) {
        emitir('modulo-lazy', err || mensagem);
        return;
      }
      despacharErroAuto({
        tipo: 'js',
        mensagem,
        arquivo: ev && typeof ev.filename === 'string' ? ev.filename : '',
        stack: err && err.stack ? String(err.stack) : '',
        erro: err || null,
      });
    };
    ouvinteRejWin = (ev) => {
      const r = ev && ev.reason;
      const mensagem = typeof r === 'string' ? r : (r && r.message) || '';
      if (ehErroImportModulo(mensagem)) {
        emitir('modulo-lazy', r || mensagem);
        return;
      }
      despacharErroAuto({
        tipo: 'js',
        mensagem,
        stack: r && r.stack ? String(r.stack) : '',
        erro: r && typeof r === 'object' ? r : null,
      });
    };
    window.addEventListener('error', ouvinteErrWin);
    window.addEventListener('unhandledrejection', ouvinteRejWin);
  }
  if (typeof BroadcastChannel === 'function') {
    try {
      canal = new BroadcastChannel(CANAL_NOME);
      canal.onmessage = (ev) => {
        const d = ev && ev.data;
        if (!d || d.tipo !== 'visto' || typeof d.assin !== 'string') return;
        const em = typeof d.em === 'number' ? d.em : Date.now();
        registrarVisto(d.assin, typeof d.curta === 'string' ? d.curta : '', em);
      };
    } catch {
      canal = null;
    }
  }
}

/** Desliga os ganchos e limpa o estado (útil em testes). */
export function desligarAutoErro() {
  if (!ligado) return;
  ligado = false;
  aoErroApi(null);
  for (const off of soltarBus) {
    try { if (typeof off === 'function') off(); } catch {}
  }
  soltarBus = [];
  if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
    if (ouvinteErrWin) window.removeEventListener('error', ouvinteErrWin);
    if (ouvinteRejWin) window.removeEventListener('unhandledrejection', ouvinteRejWin);
  }
  ouvinteErrWin = null;
  ouvinteRejWin = null;
  if (canal) {
    try { canal.close(); } catch {}
    canal = null;
  }
  limparEstado();
}
