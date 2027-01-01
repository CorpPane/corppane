// Apps no Palco Web (CM-20.5, CTM-43), Cartão Embutido APP-34 (CM-22.1), Handshake /_nucleo/embutir (d1-d5),
// Lista Fechada postMessage (CM-22.5), Rascunho /conversas/nova#rascunho=<id> (CM-22.4),
// Contexto da Tela opt-in (CM-22.6, CTM-42) e Espaços Salvos por (pessoa, area).
// 100% CSP C-8 / Trusted Types: zero element.style, zero HTML cru no DOM, targetOrigin sempre exato.

import { h, botao, limpar } from '../dom.js';
import {
  estado, emitir, logado, aindaValido, sinalAreaAtual,
  chaveEspacosArea, lerPref, salvarPref, areaAtual,
} from '../estado.js';
import {
  chamar, enc, novaChave, ErroApi, mensagemAmigavel,
} from '../api.js';
import { validarOrigemAppIsolado } from '../abas.js';
import { revelarEm, contarOcultos } from '../revelar.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { txt } from '../util.js';
import { botaoPedirIa, pedidoInvestigarM73 } from './pedir-ia.js';

export const SANDBOX_PALCO_WEB = 'allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox';
export const SANDBOX_CARTAO_APP34 = 'allow-scripts allow-same-origin allow-forms';
export const TIMEOUT_EMBUTIR_MS = 10000;
export const MAX_TITULO_TELA = 120;
export const MAX_DETALHE_TELA = 140;
export const TTL_TELA_MS = 30 * 60 * 1000;
export const ALTURA_CARTAO_MIN = 80;
export const ALTURA_CARTAO_MAX = 1200;
export const MAX_ESPACOS_AREA = 12;

const TEMAS_VALIDOS = new Set(['claro', 'escuro', 'sistema']);
const RE_ID_RASCUNHO = /^[A-Za-z0-9._:-]{8,256}$/;

/** Carrega o CSS estático lazy do Palco de Apps e Espaços (style-src 'self', zero inline). */
export function garantirCssAppsPalco() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-apps-palco')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-apps-palco';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/apps-palco.css', import.meta.url).href;
  document.head.append(link);
}
garantirCssAppsPalco();

/** CM-20.5: cria <iframe> do palco gravando sandbox e referrerpolicy ANTES de src. */
export function criarIframePalco(urlEmbutir, titulo) {
  const ifr = document.createElement('iframe');
  ifr.className = 'app-iframe';
  ifr.setAttribute('sandbox', SANDBOX_PALCO_WEB);
  ifr.setAttribute('referrerpolicy', 'no-referrer');
  ifr.setAttribute('title', txt(titulo, 'Aplicação no palco'));
  ifr.src = urlEmbutir;
  return ifr;
}

/** CM-22.1: cria <iframe> de cartão APP-34 fechado (sem allow-popups nem allow-popups-to-escape-sandbox). */
export function criarIframeCartaoApp34(urlEmbutir, titulo) {
  const ifr = document.createElement('iframe');
  ifr.className = 'cartao-app34-iframe';
  ifr.setAttribute('sandbox', SANDBOX_CARTAO_APP34);
  ifr.setAttribute('referrerpolicy', 'no-referrer');
  ifr.setAttribute('title', txt(titulo, 'Cartão do app'));
  ifr.setAttribute('data-altura-cartao', '240');
  ifr.setAttribute('data-altura-px', '240');
  ifr.src = urlEmbutir;
  return ifr;
}

/** Limita altura do cartão APP-34 a 80..1200 e quantiza em passo de 40 px para CSS estático (PS-C4). */
export function limitarAlturaCartao(pxBruto) {
  const n = Number(pxBruto);
  if (!Number.isFinite(n)) return null;
  const clamped = Math.max(ALTURA_CARTAO_MIN, Math.min(ALTURA_CARTAO_MAX, Math.round(n)));
  const degrau = Math.max(ALTURA_CARTAO_MIN, Math.min(ALTURA_CARTAO_MAX, Math.round(clamped / 40) * 40));
  return { px: clamped, degrau: String(degrau) };
}

/** Sanitiza e corta contexto da tela nos limites CM-22.5 / CM-22.6 (120 / 140 chars). */
export function sanitizarContextoTela(raw, fallbackApp = {}) {
  if (!raw || typeof raw !== 'object') return null;
  const app_slug = txt(raw.app_slug || fallbackApp.slug).slice(0, 64);
  const app_nome = txt(raw.app_nome || fallbackApp.nome || app_slug).slice(0, 80);
  if (!app_slug) return null;
  const titulo = typeof raw.titulo === 'string' && raw.titulo.trim()
    ? raw.titulo.trim().slice(0, MAX_TITULO_TELA)
    : null;
  const detalhe = typeof raw.detalhe === 'string' && raw.detalhe.trim()
    ? raw.detalhe.trim().slice(0, MAX_DETALHE_TELA)
    : null;
  if (!titulo && !detalhe) return null;
  const atualizado_em = typeof raw.atualizado_em === 'string' && raw.atualizado_em
    ? raw.atualizado_em
    : new Date().toISOString();
  const ts = Date.parse(atualizado_em);
  if (Number.isFinite(ts) && Date.now() - ts > TTL_TELA_MS) return null;
  return { app_slug, app_nome, titulo, detalhe, atualizado_em };
}

/** Extrai id do rascunho em /conversas/nova#rascunho=<id> (CM-22.4). */
export function extrairRascunhoDoHash(hash) {
  const hStr = String(hash || '');
  const m = /^#rascunho=([A-Za-z0-9._:-]{8,256})$/.exec(hStr);
  return m && RE_ID_RASCUNHO.test(m[1]) ? m[1] : null;
}

const montados = new Map(); // idMontagem -> registro
const falhasNestaCarga = new Set(); // chaveFalha ('palco:<slug>' | 'cartao:<slug>:<id>') — máx 1 tentativa por carga
let escutaMensagemAtiva = false;
let aoAplicarRascunhoGlobal = null;
let obterTemaGlobal = () => 'claro';

export function configurarPonteApps({ aoAplicarRascunho, obterTema } = {}) {
  if (typeof aoAplicarRascunho === 'function') aoAplicarRascunhoGlobal = aoAplicarRascunho;
  if (typeof obterTema === 'function') obterTemaGlobal = obterTema;
  garantirEscutaMensagens();
}

function temaAtualSeguro() {
  const t = String(obterTemaGlobal ? obterTemaGlobal() : 'claro');
  return TEMAS_VALIDOS.has(t) ? t : 'claro';
}

function postarSeguro(entry, payload) {
  if (!entry || !entry.iframe || !entry.iframe.contentWindow || !entry.origemApp) return false;
  try {
    entry.iframe.contentWindow.postMessage(payload, entry.origemApp);
    return true;
  } catch {
    return false;
  }
}

/** CM-22.5: saída fechada — apenas nucleo:tema e nucleo:terminou (com targetOrigin exato). */
export function enviarTemaParaIframes(tema) {
  const t = TEMAS_VALIDOS.has(tema) ? tema : 'claro';
  for (const entry of montados.values()) {
    if (entry.autenticado) postarSeguro(entry, { tipo: 'nucleo:tema', tema: t });
  }
}

export function enviarTerminouParaIframe(idMontagem, motivo = 'encerrado') {
  const entry = montados.get(idMontagem);
  if (entry && entry.autenticado) {
    postarSeguro(entry, { tipo: 'nucleo:terminou', motivo: txt(motivo, 'encerrado') });
  }
}

function registrarTelaApp(ctx) {
  if (!ctx) return;
  estado.telasApp.set(ctx.app_slug, ctx);
  emitir('app-tela-atualizada', ctx);
}

function criarFallbackAbaPropria(slug, nome, urlDestino, motivo, { aoPedirNaCaixa, aoTentarPalco, ehCartao = false } = {}) {
  const href = urlDestino && (/^https?:\/\//.test(urlDestino) || /^\/(?!\/)/.test(urlDestino))
    ? urlDestino
    : `/apps/${enc(slug)}/abrir`;
  const link = h('a.botao.primario', {
    href,
    target: '_blank',
    rel: 'noopener noreferrer',
    'data-acao': 'abrir-aba-propria',
  }, 'Abrir em aba própria ↗');
  const titulo = ehCartao ? `Cartão ${nome}` : nome;
  const texto = motivo || 'Este app precisa abrir em aba própria do navegador para autenticar sua sessão com segurança.';
  if (ehCartao) {
    return h('div.cartao-app34', { 'data-app34-fallback': slug },
      h('div.cartao-app34-cab', h('strong', titulo), h('span.selo', 'Aba própria')),
      h('div.app-fallback-card', h('p.apoio', texto), h('div.acoes', link)),
    );
  }
  return h('div.app-fallback-box', { 'data-app-fallback': slug },
    h('div.cartao.app-fallback-card',
      h('h2', titulo),
      h('p', texto),
      h('div.acoes',
        link,
        aoTentarPalco ? botao('Tentar no palco de novo', { classe: 'pequeno', 'data-acao': 'tentar-palco-novo' }, () => aoTentarPalco()) : null,
        aoPedirNaCaixa ? botao('Conversar sobre o app', { classe: 'pequeno', icone: 'conversas' }, () => aoPedirNaCaixa()) : null,
      ),
    ),
  );
}

function acionarFallbackSemLaco(entry, motivo) {
  if (!entry || entry.caido) return;
  entry.caido = true;
  clearTimeout(entry.timer);
  clearTimeout(entry.timerConf);
  falhasNestaCarga.add(entry.chaveFalha);
  if (entry.iframe) {
    entry.iframe.removeAttribute('src');
    entry.iframe.remove();
    entry.iframe = null;
  }
  if (entry.elEstado) entry.elEstado.hidden = true;
  if (entry.elSeloCab) entry.elSeloCab.hidden = true;
  if (entry.elLinkCab) entry.elLinkCab.hidden = true;
  const fb = criarFallbackAbaPropria(entry.slug, entry.nome, entry.urlDestino, motivo, {
    aoPedirNaCaixa: entry.aoPedirNaCaixa,
    aoTentarPalco: entry.aoTentarPalco,
    ehCartao: entry.tipo === 'cartao',
  });
  if (entry.areaCorpo) limpar(entry.areaCorpo, fb);
  else if (entry.box) limpar(entry.box, fb);
  montados.delete(entry.id);
}

/**
 * Processa um evento `message` seguindo estritamente CM-22.2 e CM-22.5.
 * Exportado para testes unitários diretos além do listener global.
 */
export async function tratarMensagemIframe(event) {
  if (!event || !event.source || typeof event.origin !== 'string') return false;
  let entry = null;
  for (const e of montados.values()) {
    if (e.iframe && e.iframe.contentWindow === event.source && e.origemApp === event.origin) {
      entry = e;
      break;
    }
  }
  if (!entry) return false; // origem ou source não conferem: ignora silenciosamente sem responder

  const d = event.data;
  if (!d || typeof d !== 'object') return false;
  const tipo = typeof d.tipo === 'string' ? d.tipo : '';
  if (!tipo) return false;

  // d2: página mínima /_nucleo/embutir sinaliza que está pronta para receber o bilhete
  if (tipo === 'nucleo:pronto') {
    if (entry.bilheteEmVoo || entry.caido) return true;
    entry.pronto = true;
    entry.bilheteEmVoo = true;
    entry.autenticado = false;
    entry.bilheteEnviado = false;
    try {
      const { dados } = await chamar(`/api/v1/apps/${enc(entry.slug)}/bilhete`, {
        metodo: 'POST',
        corpo: { modo_embutido: true },
        chave: novaChave(),
        sinal: entry.sinal(),
      });
      if (entry.caido || !montados.has(entry.id)) return true;
      const bilhete = dados && typeof dados.bilhete === 'string' ? dados.bilhete : '';
      if (!bilhete) {
        acionarFallbackSemLaco(entry, 'Não foi possível emitir bilhete para este app.');
        return true;
      }
      entry.bilheteEnviado = true;
      postarSeguro(entry, {
        tipo: 'nucleo:bilhete',
        bilhete,
        destino_url: dados.destino_url || entry.urlDestino,
      });
    } catch {
      if (!entry.caido && montados.has(entry.id)) {
        acionarFallbackSemLaco(entry, 'Não foi possível autenticar o app no palco. Abra em aba própria.');
      }
    } finally {
      entry.bilheteEmVoo = false;
    }
    return true;
  }

  // Fallback explícito sem laço (CM-20.5 / CM-22.1)
  if (tipo === 'nucleo:sem_sessao') {
    acionarFallbackSemLaco(entry, 'Seu navegador bloqueou a sessão embutida deste app. Abra em aba própria.');
    return true;
  }

  // Contexto da tela opt-in (CM-22.5 / CM-22.6)
  if (tipo === 'nucleo:tela') {
    confirmarAutenticado(entry);
    const ctx = sanitizarContextoTela(
      { app_slug: entry.slug, app_nome: entry.nome, titulo: d.titulo, detalhe: d.detalhe },
      { slug: entry.slug, nome: entry.nome },
    );
    if (ctx) registrarTelaApp(ctx);
    return true;
  }

  // Rascunho por id validado no servidor (CM-22.4 / CM-22.5 — nunca aceita texto livre do iframe)
  if (tipo === 'nucleo:rascunho') {
    confirmarAutenticado(entry);
    const id = typeof d.id === 'string' ? d.id.trim() : '';
    if (!RE_ID_RASCUNHO.test(id)) return true;
    await abrirRascunhoPorId(id, {
      sessaoId: entry.sessaoId || estado.sessaoAberta || null,
      origemApp: entry.origemApp,
      aoAplicarRascunho: entry.aoAplicarRascunho || aoAplicarRascunhoGlobal,
    });
    return true;
  }

  // Abrir chat criado pelo app no portal (só UUID/id seguro de sessão, nunca URL arbitrária)
  if (tipo === 'nucleo:abrir_sessao') {
    confirmarAutenticado(entry);
    const sid = typeof d.sessao === 'string' ? d.sessao.trim() : '';
    if (!/^[A-Za-z0-9._-]{6,128}$/.test(sid)) return true;
    emitir('abrir-sessao-app', { sessao: sid, app: entry.slug });
    if (typeof window !== 'undefined' && window.history && typeof window.history.pushState === 'function') {
      try {
        window.history.pushState(null, '', `/sessoes/${enc(sid)}`);
        window.dispatchEvent(new PopStateEvent('popstate'));
      } catch {}
    }
    return true;
  }

  // Altura dinâmica: EXCLUSIVA para cartão APP-34 (80..1200 px); ignorada no palco (CM-22.5)
  if (tipo === 'nucleo:altura') {
    if (entry.tipo !== 'cartao') return false;
    confirmarAutenticado(entry);
    const lim = limitarAlturaCartao(d.px);
    if (lim && entry.iframe) {
      entry.iframe.setAttribute('data-altura-px', String(lim.px));
      entry.iframe.setAttribute('data-altura-cartao', lim.degrau);
    }
    return true;
  }

  // Qualquer outro tipo: ignorar silenciosamente sem responder (CM-22.5)
  return false;
}

function confirmarAutenticado(entry) {
  if (!entry || entry.autenticado || entry.caido) return;
  entry.autenticado = true;
  clearTimeout(entry.timer);
  clearTimeout(entry.timerConf);
  if (entry.elEstado) entry.elEstado.hidden = true;
  postarSeguro(entry, { tipo: 'nucleo:tema', tema: temaAtualSeguro() });
}

function garantirEscutaMensagens() {
  if (escutaMensagemAtiva || typeof window === 'undefined') return;
  escutaMensagemAtiva = true;
  window.addEventListener('message', (ev) => { tratarMensagemIframe(ev); });
}

function resolverAppDaAba(aba) {
  const lista = Array.isArray(estado.apps) ? estado.apps : [];
  const ach = lista.find((a) => a && (a.slug === aba.slug || a.id === aba.slug));
  const urlIsolada = (aba && aba.urlIsolada) || (ach && (ach.url_isolada || ach.url)) || '';
  const modoAbertura = (aba && aba.modoAbertura) || (ach && ach.modo_abertura) || 'janela_externa';
  const nome = (aba && aba.titulo) || (ach && ach.nome) || (aba && aba.slug) || 'App';
  return { slug: txt(aba && aba.slug), nome: txt(nome), urlIsolada: txt(urlIsolada), modoAbertura };
}

function validarUrlMesmaOrigemApp(urlBruta) {
  if (typeof urlBruta !== 'string') return null;
  const s = urlBruta.trim();
  if (!s || /[\x00-\x1f\\]/.test(s)) return null;
  if (/^\/(?!\/)/.test(s)) return s;
  if (typeof location === 'undefined' || !location.origin) return null;
  try {
    const u = new URL(s);
    if (u.username || u.password) return null;
    if ((u.protocol === 'https:' || (u.protocol === 'http:' && /^(127\.0\.0\.1|localhost|\[::1\])$/i.test(u.hostname)))
      && u.origin === location.origin) {
      return u.href;
    }
  } catch { /* ignora */ }
  return null;
}

function urlEmbutirDoApp(urlValidada, slug) {
  const u = new URL(urlValidada);
  const s = txt(slug);
  const seg = u.pathname.replace(/^\/+|\/+$/g, '').split('/')[0] || '';
  if (s && seg === s) {
    return `${u.origin}/${enc(s)}/_nucleo/embutir`;
  }
  return `${u.origin}/_nucleo/embutir`;
}

/**
 * Monta um app na aba do palco Web (CM-20.5) com handshake /_nucleo/embutir (d1-d5)
 * e fallback sem laço para "Abrir em aba própria".
 */
export function montarAppNoPalco(aba, box, opcoes = {}) {
  garantirCssAppsPalco();
  garantirEscutaMensagens();
  desmontarAppPalco(aba.id);

  const info = resolverAppDaAba(aba);
  const largo = typeof opcoes.ehDesktopLargo === 'function' ? opcoes.ehDesktopLargo() : true;
  const urlValidada = validarOrigemAppIsolado(info.urlIsolada);
  const urlMesmaOrigem = !urlValidada ? validarUrlMesmaOrigemApp(info.urlIsolada) : null;
  const urlSegura = info.modoAbertura === 'aba_isolada' ? (urlValidada || urlMesmaOrigem) : null;
  const chaveFalha = `palco:${info.slug}`;
  const jaFalhou = falhasNestaCarga.has(chaveFalha);

  const linkExterno = urlValidada || urlMesmaOrigem || `/apps/${enc(info.slug)}/abrir`;
  const emFallback = !urlSegura || !largo || jaFalhou;
  const elSeloCab = h('span.selo', { hidden: emFallback ? true : undefined }, urlValidada ? 'Palco isolado' : 'No palco');
  const elLinkCab = h('a.botao.pequeno', {
    href: linkExterno,
    target: '_blank',
    rel: 'noopener noreferrer',
    hidden: emFallback ? true : undefined,
  }, 'Abrir fora ↗');

  const cab = h('div.app-aba-cab',
    h('strong', info.nome),
    elSeloCab,
    h('div.acoes',
      opcoes.aoPedirNaCaixa ? botao('Conversar sobre o app', { classe: 'pequeno', icone: 'conversas' }, () => opcoes.aoPedirNaCaixa(aba)) : null,
      elLinkCab,
    ),
  );

  const areaCorpo = h('div.app-aba-wrap');
  const wrap = h('div.app-aba-wrap', cab, areaCorpo);
  limpar(box, wrap);

  const tentarDeNovo = () => {
    falhasNestaCarga.delete(chaveFalha);
    montarAppNoPalco(aba, box, opcoes);
  };

  if (emFallback) {
    const motivo = jaFalhou
      ? 'O modo embutido falhou nesta sessão. Use o botão abaixo para abrir em aba própria ou tentar novamente.'
      : !largo
        ? 'No celular ou em janelas estreitas (< 1280 px), apps abrem em aba própria do navegador.'
        : 'Este app não está liberado para o palco isolado e abre em aba própria para proteger sua sessão.';
    limpar(areaCorpo, criarFallbackAbaPropria(info.slug, info.nome, linkExterno, motivo, {
      aoPedirNaCaixa: opcoes.aoPedirNaCaixa ? () => opcoes.aoPedirNaCaixa(aba) : null,
      aoTentarPalco: jaFalhou && urlSegura && largo ? tentarDeNovo : null,
    }));
    return null;
  }

  const origemApp = urlValidada
    ? new URL(urlValidada).origin
    : (typeof location !== 'undefined' && location.origin ? location.origin : '');
  const urlIframe = urlValidada ? urlEmbutirDoApp(urlValidada, info.slug) : urlMesmaOrigem;
  const elEstado = h('div.app-palco-estado', { role: 'status' }, h('span', urlValidada ? 'Conectando sessão isolada do app…' : 'Carregando app no palco…'));
  const iframe = criarIframePalco(urlIframe, info.nome);
  const ctl = typeof AbortController === 'function' ? new AbortController() : null;
  const timeoutMs = Number.isFinite(Number(opcoes.timeoutMs)) ? Number(opcoes.timeoutMs) : TIMEOUT_EMBUTIR_MS;

  const entry = {
    id: aba.id,
    tipo: 'palco',
    slug: info.slug,
    nome: info.nome,
    origemApp,
    urlDestino: urlSegura,
    chaveFalha,
    sessaoId: null,
    iframe,
    box,
    areaCorpo,
    elEstado,
    elSeloCab,
    elLinkCab,
    pronto: false,
    bilheteEnviado: false,
    autenticado: false,
    caido: false,
    ctl,
    sinal: () => (ctl ? ctl.signal : sinalAreaAtual()),
    aoPedirNaCaixa: opcoes.aoPedirNaCaixa ? () => opcoes.aoPedirNaCaixa(aba) : null,
    aoTentarPalco: tentarDeNovo,
    aoAplicarRascunho: opcoes.aoAplicarRascunho || aoAplicarRascunhoGlobal,
    timer: null,
    timerConf: null,
  };

  if (urlValidada) {
    iframe.addEventListener('load', () => {
      if (entry.caido || !entry.bilheteEnviado || entry.autenticado) return;
      // Após o 303 do d5, dá breve janela para eventual nucleo:sem_sessao antes de confirmar autenticado
      clearTimeout(entry.timerConf);
      entry.timerConf = setTimeout(() => {
        if (!entry.caido && !entry.autenticado && montados.has(entry.id)) confirmarAutenticado(entry);
      }, 180);
    });
  } else {
    iframe.addEventListener('load', () => {
      if (entry.caido || entry.autenticado) return;
      entry.autenticado = true;
      clearTimeout(entry.timer);
      if (entry.elEstado) entry.elEstado.hidden = true;
    });
    iframe.addEventListener('error', () => {
      if (!entry.caido) acionarFallbackSemLaco(entry, 'Não foi possível carregar o app no palco. Abra em aba própria.');
    });
  }

  entry.timer = setTimeout(() => {
    if (!entry.autenticado && !entry.caido) {
      acionarFallbackSemLaco(entry, 'Tempo esgotado ao iniciar o app no palco (10 s). Abra em aba própria.');
    }
  }, timeoutMs);

  montados.set(entry.id, entry);
  limpar(areaCorpo, elEstado, iframe);
  return entry;
}

/**
 * Monta um cartão embutido APP-34 dentro de uma conversa (CM-22.1 / CTM-42).
 * Sandbox fechado (sem allow-popups nem allow-popups-to-escape-sandbox), suporta nucleo:altura 80..1200.
 */
export function montarCartaoApp34(box, { id, slug, nome, urlIsolada, sessaoId, timeoutMs, aoAplicarRascunho } = {}) {
  garantirCssAppsPalco();
  garantirEscutaMensagens();
  const idMont = txt(id, `cartao-${slug}-${Date.now()}`);
  desmontarAppPalco(idMont);

  const s = txt(slug);
  const tit = txt(nome, s);
  const urlSegura = validarOrigemAppIsolado(urlIsolada);
  const chaveFalha = `cartao:${s}:${idMont}`;
  const jaFalhou = falhasNestaCarga.has(chaveFalha);

  if (!urlSegura || jaFalhou) {
    limpar(box, criarFallbackAbaPropria(s, tit, urlSegura || `/apps/${enc(s)}/abrir`, 'Abra este cartão em aba própria.', { ehCartao: true }));
    return null;
  }

  const origemApp = new URL(urlSegura).origin;
  const iframe = criarIframeCartaoApp34(urlEmbutirDoApp(urlSegura, s), tit);
  const ctl = typeof AbortController === 'function' ? new AbortController() : null;
  const tMs = Number.isFinite(Number(timeoutMs)) ? Number(timeoutMs) : TIMEOUT_EMBUTIR_MS;
  const elEstado = h('div.app-palco-estado', { role: 'status' }, h('span', 'Carregando cartão…'));
  const card = h('div.cartao-app34', { 'data-cartao-app34': s },
    h('div.cartao-app34-cab', h('strong', tit), h('span.selo', 'Cartão do app')),
    elEstado,
    iframe,
  );

  const entry = {
    id: idMont,
    tipo: 'cartao',
    slug: s,
    nome: tit,
    origemApp,
    urlDestino: urlSegura,
    chaveFalha,
    sessaoId: sessaoId || null,
    iframe,
    box,
    areaCorpo: null,
    elEstado,
    pronto: false,
    bilheteEnviado: false,
    autenticado: false,
    caido: false,
    ctl,
    sinal: () => (ctl ? ctl.signal : sinalAreaAtual()),
    aoAplicarRascunho: aoAplicarRascunho || aoAplicarRascunhoGlobal,
    timer: null,
    timerConf: null,
  };

  iframe.addEventListener('load', () => {
    if (entry.caido || !entry.bilheteEnviado || entry.autenticado) return;
    clearTimeout(entry.timerConf);
    entry.timerConf = setTimeout(() => {
      if (!entry.caido && !entry.autenticado && montados.has(entry.id)) confirmarAutenticado(entry);
    }, 180);
  });

  entry.timer = setTimeout(() => {
    if (!entry.autenticado && !entry.caido) {
      acionarFallbackSemLaco(entry, 'Tempo esgotado ao carregar o cartão (10 s). Abra em aba própria.');
    }
  }, tMs);

  montados.set(entry.id, entry);
  limpar(box, card);
  return entry;
}

export function desmontarAppPalco(idMontagem) {
  const entry = montados.get(idMontagem);
  if (!entry) return;
  entry.caido = true;
  clearTimeout(entry.timer);
  clearTimeout(entry.timerConf);
  if (entry.ctl) {
    try { entry.ctl.abort(); } catch { /* ignora */ }
  }
  if (entry.iframe) {
    entry.iframe.removeAttribute('src');
    entry.iframe.remove();
  }
  montados.delete(idMontagem);
}

export function limparAppsPalco({ resetarTentativas = false } = {}) {
  for (const id of [...montados.keys()]) desmontarAppPalco(id);
  if (resetarTentativas) falhasNestaCarga.clear();
}

/** CM-22.4: consome um rascunho no servidor e envia ao compositor (nunca envia sozinho). */
export async function abrirRascunhoPorId(id, { sessaoId = null, origemApp = null, aoAplicarRascunho } = {}) {
  if (!RE_ID_RASCUNHO.test(String(id || ''))) {
    avisar('Identificador de rascunho inválido.', true);
    return null;
  }
  const corpo = {};
  if (sessaoId) corpo.sessao_id = sessaoId;
  if (origemApp) corpo.origem_app = origemApp;
  try {
    const { dados } = await chamar(`/api/v1/conversas/rascunhos/${enc(id)}/abrir`, {
      metodo: 'POST',
      corpo,
      sinal: sinalAreaAtual(),
    });
    const rasc = {
      app_slug: txt(dados.app_slug),
      app_nome: txt(dados.app_nome || dados.app_slug, 'App'),
      texto: typeof dados.texto === 'string' ? dados.texto : '',
      // : rascunho que veio da extensão do Chrome, não de um app hospedado.
      extensao_chrome: dados.origem === 'extensao_chrome',
      origem_entrada: 'compartilhar',
      sessaoId: sessaoId || null,
    };
    const fn = aoAplicarRascunho || aoAplicarRascunhoGlobal;
    if (fn) fn(rasc);
    return rasc;
  } catch (e) {
    if (!(e instanceof ErroApi && e.status === 401)) {
      avisar(e instanceof ErroApi && e.status === 404 ? 'Rascunho indisponível, expirado ou já utilizado.' : mensagemAmigavel(e), true);
    }
    return null;
  }
}

/** CM-22.4: lê /conversas/nova#rascunho=<id>, limpa o fragmento na hora com replaceState e abre. */
export async function consumirRascunhoDaUrl(idExplicito = null, opcoes = {}) {
  const id = idExplicito || (typeof location !== 'undefined' ? extrairRascunhoDoHash(location.hash) : null);
  if (!id) return null;
  if (typeof history !== 'undefined' && typeof history.replaceState === 'function') {
    history.replaceState(null, '', '/caixa');
  }
  return abrirRascunhoPorId(id, opcoes);
}

/** CM-22.6: carrega contextos de tela válidos (<= 30 min) da ponte /_nucleo/ponte/tela. */
export async function carregarTelasApps() {
  if (!logado()) return [];
  const ger = estado.geracaoArea;
  const area = estado.areaAtiva;
  try {
    const { dados } = await chamar('/api/v1/apps/telas', { sinal: sinalAreaAtual() });
    if (!aindaValido(ger, area)) return [];
    const lista = Array.isArray(dados.telas) ? dados.telas : [];
    const validas = [];
    for (const raw of lista) {
      const ctx = sanitizarContextoTela(raw);
      if (ctx) {
        estado.telasApp.set(ctx.app_slug, ctx);
        validas.push(ctx);
      }
    }
    emitir('app-tela-atualizada');
    return validas;
  } catch {
    return [];
  }
}

/** Monta a faixa visual de rascunho vindo de app com alertas de caracteres ocultos. */
export function renderFaixaRascunhoApp(el, rasc, aoDescartar) {
  if (!el) return;
  if (!rasc) {
    el.hidden = true;
    limpar(el);
    return;
  }
  const oc = contarOcultos(rasc.texto || '');
  const avisoM73 = oc > 0
    ? h('span.selo.vez', { 'data-m73-alerta': String(oc) }, `${oc} caractere(s) oculto(s)`)
    : null;
  const preM73 = oc > 0 ? h('div.apoio.mono') : null;
  if (preM73) revelarEm(preM73, rasc.texto || '');
  const titulo = h('span');
  const origemTxt = rasc.extensao_chrome ? 'da extensão do Chrome' : `do app ${txt(rasc.app_nome, 'App')}`;
  if (rasc.extensao_chrome) {
    titulo.append('Rascunho vindo da extensão do Chrome · revise antes de enviar');
  } else {
    titulo.append('Rascunho vindo do app ');
    const nomeEl = h('strong');
    revelarEm(nomeEl, txt(rasc.app_nome, 'App'));
    titulo.append(nomeEl, ' · revise antes de enviar');
  }
  const btIaM73 = oc > 0
    ? botaoPedirIa(
      () => pedidoInvestigarM73({ origem: `no rascunho vindo ${origemTxt}`, quantidade: oc }),
      { classe: 'fantasma pequeno', origem: 'app-rascunho-m73', rotuloAria: rasc.extensao_chrome ? 'Pedir pra IA investigar caracteres ocultos no rascunho da extensão do Chrome' : 'Pedir pra IA investigar caracteres ocultos no rascunho do app' },
    )
    : null;
  limpar(el,
    h('div', titulo, avisoM73 ? ' ' : null, avisoM73, preM73),
    h('div.acoes',
      btIaM73,
      botao('Limpar origem', { classe: 'fantasma pequeno', 'data-acao': 'limpar-rascunho-app' }, () => aoDescartar && aoDescartar()),
    ),
  );
  el.hidden = false;
}

/** Monta barra de chips opt-in de contexto da tela no compositor (CM-22.6). */
export function renderChipsContextoTela(el, anexadoSlug, aoAlternar) {
  if (!el) return;
  const telas = [...estado.telasApp.values()].filter((t) => sanitizarContextoTela(t));
  if (!telas.length) {
    el.hidden = true;
    limpar(el);
    return;
  }
  const chips = telas.map((t) => {
    const ativo = anexadoSlug === t.app_slug;
    const oc = contarOcultos(`${t.titulo || ''} ${t.detalhe || ''}`);
    const spanTxt = h('span.tela-chip-txt');
    const resumo = [t.app_nome, t.titulo, t.detalhe].filter(Boolean).join(' — ');
    revelarEm(spanTxt, resumo);
    const payload = { app_slug: t.app_slug, app_nome: t.app_nome, titulo: t.titulo, detalhe: t.detalhe };
    const bt = h('button.tela-chip-bt', {
      type: 'button',
      'aria-pressed': ativo ? 'true' : 'false',
      'data-tela-app': t.app_slug,
      title: `${ativo ? 'Remover contexto' : 'Anexar contexto da tela'}: ${resumo}`,
      on: { click: () => aoAlternar(ativo ? null : payload) },
    },
      h('span', ativo ? '✓ Tela:' : '+ Anexar tela:'),
      spanTxt,
      oc > 0 ? h('span.selo.vez', { 'data-m73-alerta': String(oc) }, `${oc} oculto(s)`) : null,
    );
    return bt;
  });
  limpar(el, ...chips);
  el.hidden = false;
}

/** Atualiza faixa de rascunho e chips de contexto em qualquer compositor (Conversa ou Caixa). */
export function sincronizarCompositorPonte(comp, elRasc, elTelas) {
  if (!comp || comp.destruida) return;
  renderFaixaRascunhoApp(elRasc, comp.rascunhoApp, () => {
    comp.rascunhoApp = null;
    sincronizarCompositorPonte(comp, elRasc, elTelas);
  });
  renderChipsContextoTela(elTelas, comp.contextoTelaAnexado && comp.contextoTelaAnexado.app_slug, (t) => {
    comp.contextoTelaAnexado = t;
    sincronizarCompositorPonte(comp, elRasc, elTelas);
  });
}

export function aplicarRascunhoNoAlvo(rasc, conversa, irCaixa) {
  if (!rasc) return;
  const alvo = conversa && (!rasc.sessaoId || conversa.sessao === rasc.sessaoId) ? conversa : irCaixa();
  if (!alvo || alvo.destruida) return;
  alvo.rascunhoApp = { ...rasc, origem_entrada: 'compartilhar' };
  const campo = alvo.texto || alvo.campoTexto;
  if (campo) campo.value = typeof rasc.texto === 'string' ? rasc.texto : '';
  sincronizarCompositorPonte(alvo, alvo.elRascunhoApp, alvo.elTelasApp);
  if (typeof alvo.focarCompositor === 'function') alvo.focarCompositor();
}

// ---------- Espaços Salvos por (pessoa, area) ----------

export function listarEspacosSalvos(area = estado.areaAtiva) {
  if (!logado()) return [];
  const k = chaveEspacosArea(estado.eu.pessoa, area);
  if (!k) return [];
  try {
    const bruto = lerPref(k);
    if (!bruto) return [];
    const d = JSON.parse(bruto);
    if (!d || d.v !== 1 || !Array.isArray(d.espacos)) return [];
    return d.espacos.filter((x) => x && typeof x.id === 'string' && typeof x.nome === 'string' && x.arranjo);
  } catch {
    return [];
  }
}

function gravarEspacosSalvos(lista, area = estado.areaAtiva) {
  if (!logado()) return false;
  const k = chaveEspacosArea(estado.eu.pessoa, area);
  if (!k) return false;
  return salvarPref(k, JSON.stringify({ v: 1, espacos: lista.slice(0, MAX_ESPACOS_AREA) }));
}

export function salvarEspacoAtual(nomeBruto, arranjo, area = estado.areaAtiva) {
  const nome = String(nomeBruto || '').trim().slice(0, 60);
  if (!nome || !arranjo || !logado()) return null;
  const lista = listarEspacosSalvos(area);
  const item = {
    id: `esp-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    nome,
    atualizado_em: new Date().toISOString(),
    arranjo,
  };
  const semDup = lista.filter((x) => x.nome.toLowerCase() !== nome.toLowerCase());
  semDup.unshift(item);
  gravarEspacosSalvos(semDup, area);
  return item;
}

export function apagarEspacoSalvo(id, area = estado.areaAtiva) {
  if (!id || !logado()) return false;
  const lista = listarEspacosSalvos(area);
  const prox = lista.filter((x) => x.id !== id);
  if (prox.length === lista.length) return false;
  gravarEspacosSalvos(prox, area);
  return true;
}

export function abrirDialogoEspacos({ abas } = {}) {
  garantirCssAppsPalco();
  if (!abas || !logado()) return null;
  const area = areaAtual();
  const campoNome = h('input.campo', {
    type: 'text',
    placeholder: 'Nome do espaço (ex.: Revisão + Terminal)',
    'aria-label': 'Nome do espaço salvo',
    maxlength: '60',
    autocomplete: 'off',
  });
  const ul = h('ul.espacos-lista', { 'aria-label': 'Espaços salvos desta área' });
  let dlg = null;

  const desenhar = () => {
    const itens = listarEspacosSalvos(estado.areaAtiva);
    if (!itens.length) {
      const presets = ['Revisão + Terminal', 'Código + Prévia', 'Gestão + Caixa'];
      limpar(ul, h('li.espacos-vazio',
        h('span.apoio', 'Nenhum espaço salvo nesta área. Use um nome rápido ou digite acima:'),
        h('div.espacos-presets', presets.map((nomePre) => botao(nomePre, {
          classe: 'pequeno',
          'data-espaco-preset': nomePre,
        }, () => {
          campoNome.value = nomePre;
          campoNome.focus();
        }))),
      ));
      return;
    }
    limpar(ul, itens.map((esp) => {
      const paineis = Array.isArray(esp.arranjo && esp.arranjo.paineis) ? esp.arranjo.paineis : [];
      const qtdAbas = paineis.reduce((acc, p) => acc + (Array.isArray(p.abas) ? p.abas.length : 0), 0);
      const splitTxt = esp.arranjo && esp.arranjo.splitDir ? ` · dividido ${esp.arranjo.splitDir === 'v' ? 'V' : 'H'} (${esp.arranjo.splitPct || '50'}%)` : '';
      const titEl = h('strong');
      revelarEm(titEl, esp.nome);
      return h('li.espaco-item', { 'data-espaco-id': esp.id },
        h('div.espaco-info', titEl, h('span.apoio', `${qtdAbas} aba${qtdAbas === 1 ? '' : 's'}${splitTxt}`)),
        h('div.acoes',
          botao('Restaurar', { classe: 'primario pequeno', 'data-espaco-acao': 'restaurar' }, () => {
            abas.aplicarArranjo(esp.arranjo);
            if (dlg) dlg.close();
            avisar(`Espaço "${esp.nome}" restaurado.`);
          }),
          botao('Apagar', { classe: 'fantasma pequeno perigo', 'data-espaco-acao': 'apagar' }, () => {
            apagarEspacoSalvo(esp.id);
            desenhar();
          }),
        ),
      );
    }));
  };

  const form = h('form.espacos-form',
    campoNome,
    botao('Salvar atual', { classe: 'primario', tipo: 'submit', 'data-espaco-acao': 'salvar' }),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const nome = campoNome.value.trim();
    if (!nome) return;
    const arr = abas.exportarArranjo();
    if (!arr) return;
    salvarEspacoAtual(nome, arr);
    campoNome.value = '';
    desenhar();
    avisar(`Espaço "${nome}" salvo.`);
  });

  desenhar();
  dlg = abrirDialogo({
    titulo: `Espaços salvos · ${area.nome || estado.areaAtiva}`,
    corpo: [
      h('p.apoio', 'Salve e restaure arranjos de abas e divisões desta área (apenas metadados locais; limpos ao sair).'),
      form,
      ul,
    ],
  });
  campoNome.focus();
  return dlg;
}

// ---------- Coordenador lazy das abas Onda 3 (mantém main.js mínimo sob C-33) ----------
let navMod = null;
let termMod = null;
let srvMod = null;
const ehAbaSrv = (aba) => /^(term-ssh|sftp):/.test(String(aba.chave || ''));

export async function montarAbaDinamica(aba, box, ctx) {
  if (!aba || !logado()) return;
  const ger = estado.geracaoArea;
  const area = estado.areaAtiva;
  if (ehAbaSrv(aba)) {
    // W-149/W-150: Terminal SSH e SFTP de Servidores
    srvMod = srvMod || await import('./servidores-abas.js');
    if (aindaValido(ger, area) && ctx.abas && (ctx.abas.corposTerm.has(aba.id) || ctx.abas.iframesApp.has(aba.id))) {
      await srvMod.montarAbaServidor(aba, box, ctx);
    }
  } else if (aba.tipo === 'navegador') {
    navMod = navMod || await import('./navegador-aba.js');
    if (aindaValido(ger, area) && ctx.abas && ctx.abas.corposNav.has(aba.id)) {
      navMod.montarAbaNavegador(aba, box, area, {
        aoAbrirArquivo: ctx.aoAbrirArquivo,
        aoMudarTitulo: (t) => ctx.abas && ctx.abas.definirTituloAba(aba.id, t),
        ao401: ctx.ao401,
      });
    }
  } else if (aba.tipo === 'terminal') {
    termMod = termMod || await import('./terminal-aba.js');
    if (aindaValido(ger, area) && ctx.abas && ctx.abas.corposTerm.has(aba.id)) {
      termMod.montarAbaTerminal(aba, box, area, { ao401: ctx.ao401 });
    }
  } else if (aba.tipo === 'app') {
    if (aindaValido(ger, area) && ctx.abas && ctx.abas.iframesApp.has(aba.id)) {
      montarAppNoPalco(aba, box, {
        ehDesktopLargo: ctx.largo,
        aoPedirNaCaixa: ctx.aoPedirNaCaixa,
        aoAplicarRascunho: ctx.aoAplicarRascunho,
      });
    }
  }
}

export function desmontarAbaDinamica(abaId, tipo) {
  if (srvMod && srvMod.desmontarAbaServidor(abaId)) return;
  if (tipo === 'navegador' && navMod) navMod.desmontarAbaNavegador(abaId);
  else if (tipo === 'terminal' && termMod) termMod.desmontarAbaTerminal(abaId);
  else if (tipo === 'app') desmontarAppPalco(abaId);
}

export function limparOnda3(sairSessao = false) {
  if (navMod) navMod.limparAbasNavegador();
  if (termMod) termMod.limparAbasTerminal();
  if (srvMod) srvMod.zerarServidores(); // fecha terminal/SFTP e zera o store, mesmo sem Conexões aberta (R2 A-2)
  limparAppsPalco({ resetarTentativas: sairSessao });
}

export function sincronizarVisibilidadeNav(abas) {
  if (!navMod || !abas) return;
  navMod.atualizarVisibilidadeAbasNavegador(abas.paineis.filter((p) => !p.recolhido && p.ativaId).map((p) => p.ativaId));
}

export function notificarEventoOnda3(nome, dados) {
  if ((nome === 'navegador.estado' || nome === 'navegador.ajuda') && navMod) {
    navMod.notificarEventoNavegador(nome, dados);
  }
}
