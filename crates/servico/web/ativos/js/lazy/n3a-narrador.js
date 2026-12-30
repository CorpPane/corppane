// P2 leve · Narrador Fase 1 só no navegador (Web Speech API, zero chamada de TTS ao servidor).
// Carregado sob demanda via n3a-conversa.js (0 B na Faixa 1).
// CSP C-8 / Trusted Types: só h(), createElementNS e textContent; zero estilo inline.
// W-95 / PS-C2: parada limpa em estado-limpo, area-trocada, sessao-saindo e fechamento da conversa.

import { h, botao } from '../dom.js';
import { cabecalhosAuth } from '../api.js';
import { avisar } from '../dialogos.js';
import { ouvir, estado, ehSoApps, vistaVisivel } from '../estado.js';
import { inserirAntes } from './n3a-compositor.js';

let vozTtsModo = null; // null | 'api' | 'navegador' | 'desligado'
let vozVelocidadePadrao = null;
let vozIdPadrao = '';
let autoLerRespostas = false;
let promConfigVoz = null;
let audioAtivo = null; // { src, ctx, gain, ctl, velocidade }
let volumeAtual = 1;

export function normalizarVolume(v, padrao = 1) {
  const n = Number(v);
  if (!Number.isFinite(n)) return padrao;
  return Math.max(0, Math.min(1, Math.round(n * 100) / 100));
}

export function obterVolumeNarrador() {
  return volumeAtual;
}

/** Ajusta o volume (0..1) global do narrador e aplica ao vivo no áudio em reprodução (GainNode). */
export function definirVolumeNarrador(v) {
  volumeAtual = normalizarVolume(v, volumeAtual);
  if (audioAtivo && audioAtivo.gain && audioAtivo.gain.gain) {
    try {
      const ctx = audioAtivo.ctx;
      if (ctx && typeof audioAtivo.gain.gain.setValueAtTime === 'function' && Number.isFinite(ctx.currentTime)) {
        audioAtivo.gain.gain.setValueAtTime(volumeAtual, ctx.currentTime);
      } else {
        audioAtivo.gain.gain.value = volumeAtual;
      }
    } catch {
      try { audioAtivo.gain.gain.value = volumeAtual; } catch { /* ignora */ }
    }
  }
  return volumeAtual;
}

/** Ajusta a velocidade de fala ao vivo quando o áudio da API está tocando. */
export function definirVelocidadeNarrador(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return velocidadeAtual;
  velocidadeAtual = n;
  if (audioAtivo) {
    audioAtivo.velocidade = n;
    if (audioAtivo.src && audioAtivo.src.playbackRate) {
      try { audioAtivo.src.playbackRate.value = n; } catch { /* ignora */ }
    }
  }
  return velocidadeAtual;
}

function aplicarConfigVoz(dados) {
  if (!dados || typeof dados !== 'object') return;
  const tts = dados.tts && typeof dados.tts === 'object' ? dados.tts : null;
  if (tts) {
    const metodos = Array.isArray(tts.metodos) ? tts.metodos : [];
    const ativoTts = metodos.find((m) => m && m.ativo !== false) || null;
    const modo = typeof tts.modo === 'string' && tts.modo
      ? tts.modo
      : (ativoTts ? (ativoTts.provedor === 'navegador' ? 'navegador' : 'api') : (metodos.length ? 'desligado' : null));
    if (modo) vozTtsModo = modo;
    const vel = Number((ativoTts && ativoTts.velocidade) ?? tts.velocidade);
    vozVelocidadePadrao = Number.isFinite(vel) && vel > 0 ? vel : null;
    if (vozVelocidadePadrao !== null) velocidadeAtual = vozVelocidadePadrao;
    vozIdPadrao = String((ativoTts && ativoTts.voz) ?? tts.voz ?? '').trim();
  }
  if (dados.auto_ler_respostas !== undefined) {
    autoLerRespostas = Boolean(dados.auto_ler_respostas);
  }
}

export function invalCacheVoz(dados = null) {
  promConfigVoz = null;
  if (dados && typeof dados === 'object' && (dados.tts || dados.auto_ler_respostas !== undefined)) {
    aplicarConfigVoz(dados);
    return;
  }
  vozTtsModo = typeof dados === 'string' ? dados : null;
  if (!vozTtsModo) {
    vozVelocidadePadrao = null;
    vozIdPadrao = '';
    autoLerRespostas = false;
  }
}

export async function garantirConfigVoz(g = globalThis) {
  if (!estado.eu || ehSoApps()) return null;
  if (vozTtsModo !== null) {
    return { modo: vozTtsModo, velocidade: vozVelocidadePadrao, voz: vozIdPadrao, auto_ler_respostas: autoLerRespostas };
  }
  if (promConfigVoz) return promConfigVoz;
  const chamarFetch = g && typeof g.fetch === 'function'
    ? g.fetch.bind(g)
    : (typeof fetch === 'function' ? fetch : null);
  if (!chamarFetch) return null;
  promConfigVoz = (async () => {
    try {
      const res = await chamarFetch('/api/v1/config/voz', {
        method: 'GET',
        headers: cabecalhosAuth({ Accept: 'application/json' }),
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (!res || !res.ok) return null;
      const dados = await res.json().catch(() => null);
      if (!dados || typeof dados !== 'object') return null;
      aplicarConfigVoz(dados);
      return dados;
    } catch {
      return null;
    } finally {
      promConfigVoz = null;
    }
  })();
  return promConfigVoz;
}

function pararAudioApi() {
  if (!audioAtivo) return;
  const a = audioAtivo;
  audioAtivo = null;
  try { if (a.ctl) a.ctl.abort(); } catch { /* ignora */ }
  try { if (a.src) a.src.stop(); } catch { /* ignora */ }
  try { if (a.ctx) a.ctx.close(); } catch { /* ignora */ }
}

function lerCabecalho(res, nome) {
  if (!res || !res.headers || typeof res.headers.get !== 'function') return '';
  return String(res.headers.get(nome) || res.headers.get(nome.toLowerCase()) || '').trim();
}

function falarViaNavegador(texto, { idioma = 'pt-BR', velocidade = 1, volume = volumeAtual, aoFim, g = globalThis, provedor = 'navegador', fallback = false } = {}) {
  const synth = g && g.speechSynthesis;
  const Utterance = g && g.SpeechSynthesisUtterance;
  if (synth && typeof Utterance === 'function') {
    const utt = new Utterance(String(texto));
    utt.lang = String(idioma || 'pt-BR');
    utt.rate = Number(velocidade) || 1;
    utt.volume = normalizarVolume(volume, volumeAtual);
    if (typeof synth.getVoices === 'function') {
      const v = escolherVozPtBr(synth.getVoices());
      if (v) utt.voice = v;
    }
    utt.onend = () => { if (aoFim) aoFim(); };
    utt.onerror = () => { if (aoFim) aoFim(); };
    try { synth.cancel(); } catch { /* ignora */ }
    synth.speak(utt);
    return { modo: 'navegador', provedor, fallback };
  }
  if (aoFim) aoFim();
  return { modo: 'navegador', provedor, fallback, indisponivel: true };
}

/** Divide texto longo em blocos naturais por frase para reduzir a latência do 1º áudio na API. */
export function fatiarTextoTts(texto, maxChars = 340) {
  const limpo = String(texto || '').replace(/\s+/g, ' ').trim();
  if (!limpo) return [];
  if (limpo.length <= maxChars) return [limpo];
  const partes = limpo.split(/(?<=[.!?…:;])\s+/);
  const blocos = [];
  let atual = '';
  for (const p of partes) {
    if (!p) continue;
    if (!atual) {
      atual = p;
    } else if (atual.length + 1 + p.length <= maxChars) {
      atual = `${atual} ${p}`;
    } else {
      blocos.push(atual);
      atual = p;
    }
    while (atual.length > maxChars) {
      let corte = atual.lastIndexOf(' ', maxChars);
      if (corte < Math.floor(maxChars * 0.5)) corte = maxChars;
      blocos.push(atual.slice(0, corte).trim());
      atual = atual.slice(corte).trim();
    }
  }
  if (atual) blocos.push(atual);
  return blocos;
}

export async function tocarViaApiOuNavegador(texto, { velocidade = 1, volume = volumeAtual, voz = '', aoFim, aoErro, g = globalThis } = {}) {
  pararAudioApi();
  const volInicial = normalizarVolume(volume, volumeAtual);
  const ctl = typeof AbortController === 'function' ? new AbortController() : null;
  const reg = { ctl, src: null, ctx: null, gain: null, velocidade: Number(velocidade) || 1 };
  audioAtivo = reg;

  const tentarFallbackNavegador = (msgErro) => {
    if (audioAtivo === reg) audioAtivo = null;
    if (narradorSuportado(g)) {
      avisar('Voz do servidor indisponível; usando voz do navegador.');
      return falarViaNavegador(texto, { velocidade: reg.velocidade, volume: volInicial, aoFim, g, provedor: 'navegador', fallback: true });
    }
    if (aoErro) aoErro(msgErro);
    else avisar(msgErro, true);
    return { modo: 'erro', provedor: '', fallback: false, erro: msgErro };
  };

  const chamarFetch = g && typeof g.fetch === 'function'
    ? g.fetch.bind(g)
    : (typeof fetch === 'function' ? fetch : null);
  if (!chamarFetch) {
    return tentarFallbackNavegador('Requisição de voz indisponível.');
  }

  const buscarBloco = (bloco) => chamarFetch('/api/v1/voz/falar', {
    method: 'POST',
    headers: cabecalhosAuth({ 'Content-Type': 'application/json', 'X-Nucleo-Acao': '1' }),
    body: JSON.stringify({ texto: bloco, ...(voz ? { voz } : {}), velocidade }),
    credentials: 'same-origin',
    cache: 'no-store',
    signal: ctl ? ctl.signal : undefined,
  });

  // Se já sabemos que o servidor está em modo API e o texto é longo, fatiamos em frases
  // e pré-buscamos a próxima frase enquanto a atual toca (menos latência no Mãos Livres).
  const blocos = vozTtsModo === 'api' && String(texto || '').trim().length > 360
    ? fatiarTextoTts(texto, 340)
    : [String(texto || '')];

  let res;
  try {
    res = await buscarBloco(blocos[0]);
  } catch (e) {
    if (e && e.name === 'AbortError') return { modo: 'cancelado', provedor: '', fallback: false };
    if (audioAtivo !== reg) return { modo: 'cancelado', provedor: '', fallback: false };
    return tentarFallbackNavegador('Não foi possível conectar ao serviço de voz.');
  }

  if (audioAtivo !== reg) return { modo: 'cancelado', provedor: '', fallback: false };
  const provedorHeader = lerCabecalho(res, 'X-Voz-Provedor');
  const fallbackHeader = lerCabecalho(res, 'X-Voz-Fallback');
  const usouFallbackApi = fallbackHeader === '1' || /^true$/i.test(fallbackHeader);
  const ct = lerCabecalho(res, 'content-type').toLowerCase();

  if (!res.ok) {
    const err = await res.json().catch(() => null);
    const cod = err && err.erro && err.erro.codigo;
    const msg = (err && err.erro && err.erro.mensagem) || 'Não foi possível gerar a voz.';
    if (res.status === 409 && cod === 'voz.tts_desligado') {
      if (audioAtivo === reg) audioAtivo = null;
      if (aoErro) aoErro(msg);
      else avisar(msg, true);
      return { modo: 'desligado', provedor: '', fallback: false, erro: msg };
    }
    return tentarFallbackNavegador(msg);
  }

  if (ct.startsWith('audio/')) {
    vozTtsModo = 'api';
    try {
      const AC = g.AudioContext || g.webkitAudioContext;
      if (!AC) {
        return tentarFallbackNavegador('Reprodução de áudio indisponível neste navegador.');
      }
      const ctx = new AC();
      reg.ctx = ctx;
      if (typeof ctx.createGain === 'function') {
        const gain = ctx.createGain();
        if (gain && gain.gain) gain.gain.value = volInicial;
        gain.connect(ctx.destination);
        reg.gain = gain;
      }
      const tocarFila = async (resAtual, indice) => {
        if (audioAtivo !== reg) return;
        const proxProm = indice + 1 < blocos.length ? buscarBloco(blocos[indice + 1]).catch(() => null) : null;
        const buf = await resAtual.arrayBuffer();
        if (audioAtivo !== reg) return;
        const decodificado = await ctx.decodeAudioData(buf);
        if (audioAtivo !== reg) return;
        const src = ctx.createBufferSource();
        src.buffer = decodificado;
        if (src.playbackRate) src.playbackRate.value = Number(reg.velocidade) || 1;
        src.connect(reg.gain || ctx.destination);
        reg.src = src;
        src.onended = async () => {
          if (audioAtivo !== reg) return;
          if (proxProm) {
            const proxRes = await proxProm;
            if (audioAtivo !== reg) return;
            if (proxRes && proxRes.ok && lerCabecalho(proxRes, 'content-type').toLowerCase().startsWith('audio/')) {
              try {
                await tocarFila(proxRes, indice + 1);
                return;
              } catch { /* encerra limpo */ }
            }
          }
          if (audioAtivo === reg) {
            audioAtivo = null;
            try { ctx.close(); } catch { /* ignora */ }
            if (aoFim) aoFim();
          }
        };
        src.start(0);
      };
      await tocarFila(res, 0);
      return { modo: 'api', provedor: provedorHeader || 'api', fallback: usouFallbackApi };
    } catch {
      if (audioAtivo !== reg) return { modo: 'cancelado', provedor: '', fallback: false };
      return tentarFallbackNavegador('Falha ao decodificar o áudio da API.');
    }
  }

  const dados = await res.json().catch(() => null);
  if (audioAtivo === reg) audioAtivo = null;
  const prov = provedorHeader || String((dados && dados.provedor) || 'navegador');
  if (dados && dados.modo === 'navegador') {
    return falarViaNavegador(String(dados.texto || texto), {
      idioma: dados.idioma || 'pt-BR',
      velocidade: dados.velocidade || velocidade,
      volume: volInicial,
      aoFim,
      g,
      provedor: prov,
      fallback: usouFallbackApi,
    });
  }
  if (aoFim) aoFim();
  return { modo: 'navegador', provedor: prov, fallback: usouFallbackApi };
}

/** Ouve um texto avulso (pergunta de dúvida, teste em Voz) usando API ou navegador. */
export async function ouvirTexto(texto, { velocidade = velocidadeAtual, volume = volumeAtual, voz = '', aoFim, aoErro, g = globalThis } = {}) {
  const limpo = String(texto || '').trim();
  if (!limpo) return null;
  return await tocarViaApiOuNavegador(limpo.slice(0, 4000), { velocidade, volume, voz, aoFim, aoErro, g });
}

const SVG_NS = 'http://www.w3.org/2000/svg';

export const VELOCIDADES = [0.75, 1, 1.25, 1.5, 2];
export const MAX_CHARS_FRASE = 220;

export function formatarVelocidade(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return '1×';
  return n === 1 ? '1×' : `${String(n).replace('.', ',')}×`;
}

export function proximaVelocidade(atual = 1) {
  const idx = VELOCIDADES.indexOf(Number(atual));
  return VELOCIDADES[(idx + 1) % VELOCIDADES.length];
}

export function garantirCssNarrador() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a-narrador')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', {
    id: 'css-lazy-n3a-narrador',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/n3a-narrador.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

/** Cria SVG próprio no lazy sem mexer em dom.js (Faixa 1 intacta). */
function criarSvg(caminhos) {
  if (typeof document === 'undefined' || typeof document.createElementNS !== 'function') {
    return h('span.n3a-narrar-ico', { 'aria-hidden': 'true' });
  }
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', '17');
  svg.setAttribute('height', '17');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', 'n3a-narrar-ico');
  for (const d of caminhos) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}

const iconeAltoFalante = () => criarSvg([
  'M11 5L6 9H2v6h4l5 4V5z',
  'M15.5 8.5a5 5 0 0 1 0 7',
  'M18.5 5.5a9 9 0 0 1 0 13',
]);
const iconePausar = () => criarSvg(['M8 5v14', 'M16 5v14']);
const iconeTocar = () => criarSvg(['M7 5l12 7-12 7V5z']);
const iconePular = () => criarSvg(['M5 5l9 7-9 7V5z', 'M19 5v14']);
const iconeParar = () => criarSvg(['M6 6h12v12H6z']);

/** Verifica suporte à Web Speech API no ambiente atual. */
export function narradorSuportado(g = globalThis) {
  return Boolean(g && g.speechSynthesis && typeof g.SpeechSynthesisUtterance === 'function');
}

/**
 * Escolhe a melhor voz `pt-BR`: prioriza vozes neurais naturais (Google/Microsoft Natural/Luciana)
 * em vez da voz robótica SAPI local; só cai para SAPI local se nenhuma neural existir.
 */
export function escolherVozPtBr(vozes) {
  const lista = Array.isArray(vozes) ? vozes.filter((v) => v && typeof v.lang === 'string') : [];
  const ehPtBr = (v) => /^pt[-_]br$/i.test(v.lang.trim());
  const ehPt = (v) => /^pt([-_]|$)/i.test(v.lang.trim());
  const ehNatural = (v) => /natural|neural|google|francisca|antonio|thalita|luciana|joana/i.test(String(v.name || ''));
  return lista.find((v) => ehPtBr(v) && ehNatural(v))
    || lista.find((v) => ehPt(v) && ehNatural(v))
    || lista.find((v) => ehPtBr(v) && v.localService === true)
    || lista.find((v) => ehPt(v) && v.localService === true)
    || lista.find((v) => ehPtBr(v))
    || lista.find((v) => ehPt(v))
    || null;
}

function coletarTextoSemCodigo(no) {
  if (!no) return '';
  if (no.nodeType === 3) return no.textContent || '';
  const tag = String(no.tagName || '').toUpperCase();
  if (tag === 'PRE' || tag === 'BUTTON' || tag === 'SCRIPT' || tag === 'STYLE') return '';
  if (no.classList && (no.classList.contains('codigo-bloco') || no.classList.contains('m73-bt'))) return '';
  const filhos = no.childNodes || no.children || [];
  const partes = [];
  for (const f of filhos) {
    const t = coletarTextoSemCodigo(f);
    if (t) partes.push(t);
  }
  const bloco = /^(P|DIV|LI|H[1-6]|BLOCKQUOTE|TR|DT|DD|BR)$/.test(tag);
  return bloco ? `\n${partes.join(' ')}\n` : partes.join('');
}

/**
 * Extrai texto falável de `.prosa`, removendo `.codigo-bloco`, `pre` e botões internos.
 */
export function extrairTextoFalavel(prosaEl) {
  if (!prosaEl) return '';
  if (typeof prosaEl === 'string') return prosaEl.replace(/\s+/g, ' ').trim();
  const bruto = coletarTextoSemCodigo(prosaEl);
  return bruto
    .replace(/\r/g, '\n')
    .replace(/[ \t\f\v]+/g, ' ')
    .replace(/ *\n+ */g, '\n')
    .trim();
}

/**
 * Fatia texto em frases curtas (<= `maxChars`, padrão 220) para evitar a trava de ~15 s
 * da Web Speech API do Chrome em utterances longas.
 */
export function fatiarFrases(texto, maxChars = MAX_CHARS_FRASE) {
  const lim = Math.max(40, Number(maxChars) || MAX_CHARS_FRASE);
  const limpo = String(texto || '').trim();
  if (!limpo) return [];
  const paragrafos = limpo.split(/\n+/).map((p) => p.replace(/\s+/g, ' ').trim()).filter(Boolean);
  const saida = [];

  const quebrarLonga = (trecho) => {
    let resto = trecho.trim();
    while (resto.length > lim) {
      let corte = -1;
      for (const sep of ['; ', ': ', ', ', ' — ', ' - ', ' ']) {
        const i = resto.lastIndexOf(sep, lim);
        if (i >= Math.floor(lim * 0.4)) {
          corte = i + sep.length;
          break;
        }
      }
      if (corte <= 0) {
        const esp = resto.lastIndexOf(' ', lim);
        corte = esp > 0 ? esp + 1 : lim;
      }
      const pedaco = resto.slice(0, corte).trim();
      if (pedaco) saida.push(pedaco);
      resto = resto.slice(corte).trim();
    }
    if (resto) saida.push(resto);
  };

  for (const par of paragrafos) {
    const frases = par.split(/(?<=[.!?…])\s+/u).map((f) => f.trim()).filter(Boolean);
    for (const f of frases) {
      if (f.length <= lim) saida.push(f);
      else quebrarLonga(f);
    }
  }
  return saida;
}

// ---------------------------------------------------------------------------
// Controlador global único (uma conversa falando por vez; parada limpa W-95/PS-C2)
// ---------------------------------------------------------------------------

let velocidadeAtual = 1;
let ativo = null; // { ctrl, itens: [{ texto, turnoEl, bt }], idx, pausado, geracao, g }
let ouvintesGlobais = false;

function garantirOuvintesGlobais() {
  if (ouvintesGlobais) return;
  ouvintesGlobais = true;
  ouvir('estado-limpo', () => { invalCacheVoz(); pararNarrador(); });
  ouvir('area-trocada', () => pararNarrador());
  ouvir('sessao-saindo', () => pararNarrador());
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('pagehide', () => pararNarrador());
  }
}

export function estadoNarrador() {
  if (!ativo) return { ativo: false, pausado: false, idx: 0, total: 0, velocidade: velocidadeAtual };
  return {
    ativo: true,
    pausado: ativo.pausado,
    idx: ativo.idx,
    total: ativo.itens.length,
    velocidade: velocidadeAtual,
    sessao: ativo.ctrl.c.sessao,
  };
}

function limparEstadoBotoes(ctrl) {
  if (!ctrl || !ctrl.c || !ctrl.c.lt) return;
  for (const bt of ctrl.c.lt.querySelectorAll('button[data-acao="narrar-turno"]')) {
    bt.setAttribute('aria-pressed', 'false');
    bt.setAttribute('aria-label', 'Ouvir esta resposta');
    bt.setAttribute('title', 'Ouvir esta resposta');
  }
}

function pintarBarra(ctrl) {
  if (!ctrl) return;
  const ehDono = ativo && ativo.ctrl === ctrl;
  ctrl.bar.hidden = !ehDono;
  limparEstadoBotoes(ctrl);
  if (!ehDono) return;

  const it = ativo.itens[ativo.idx];
  if (it && it.bt && it.bt.isConnected) {
    it.bt.setAttribute('aria-pressed', 'true');
    it.bt.setAttribute('aria-label', 'Parar leitura desta resposta');
    it.bt.setAttribute('title', 'Parar leitura desta resposta');
  }

  const pos = `${Math.min(ativo.idx + 1, ativo.itens.length)}/${ativo.itens.length}`;
  ctrl.status.textContent = ativo.pausado ? `Pausado · ${pos}` : `Lendo · ${pos}`;

  ctrl.btPausar.setAttribute('aria-pressed', ativo.pausado ? 'true' : 'false');
  ctrl.btPausar.replaceChildren(
    ativo.pausado ? iconeTocar() : iconePausar(),
    h('span', ativo.pausado ? 'Retomar' : 'Pausar'),
  );
  ctrl.btPausar.setAttribute('aria-label', ativo.pausado ? 'Retomar leitura' : 'Pausar leitura');

  const velTxt = formatarVelocidade(velocidadeAtual);
  ctrl.btVel.textContent = velTxt;
  ctrl.btVel.setAttribute('aria-label', `Velocidade ${velTxt}. Trocar velocidade`);
  ctrl.btVel.setAttribute('title', `Velocidade ${velTxt} (clique para alternar)`);

  ctrl.btPular.disabled = ativo.idx + 1 >= ativo.itens.length;
}

async function falarIndiceAtual(g) {
  if (!ativo) return;
  const atual = ativo;
  const it = atual.itens[atual.idx];
  if (!it) {
    pararNarrador();
    return;
  }

  const ger = ++atual.geracao;
  if (vozTtsModo === null && estado.eu && !ehSoApps()) {
    await garantirConfigVoz(g);
    if (!ativo || ativo !== atual || ativo.geracao !== ger) return;
  }
  if (vozTtsModo === 'desligado') {
    avisar('A leitura em voz alta está desligada nas configurações.', true);
    pararNarrador();
    return;
  }
  if (vozTtsModo === 'api' && ((g && typeof g.fetch === 'function') || typeof fetch === 'function')) {
    tocarViaApiOuNavegador(it.texto, {
      velocidade: velocidadeAtual,
      volume: volumeAtual,
      voz: vozIdPadrao,
      g,
      aoFim: () => {
        if (!ativo || ativo !== atual || ativo.geracao !== ger || ativo.pausado) return;
        if (ativo.idx + 1 < ativo.itens.length) {
          ativo.idx += 1;
          pintarBarra(ativo.ctrl);
          falarIndiceAtual(g);
        } else {
          pararNarrador();
        }
      },
      aoErro: () => {
        if (!ativo || ativo !== atual || ativo.geracao !== ger) return;
        pararNarrador();
      },
    }).catch(() => {
      if (ativo && ativo === atual && ativo.geracao === ger) pararNarrador();
    });
    return;
  }

  const synth = g.speechSynthesis;
  const Utterance = g.SpeechSynthesisUtterance;
  if (!synth || typeof Utterance !== 'function') {
    avisar('Leitura por voz não disponível neste navegador.', true);
    pararNarrador();
    return;
  }

  const utt = new Utterance(it.texto);
  utt.lang = 'pt-BR';
  utt.rate = velocidadeAtual;
  utt.volume = volumeAtual;
  if (typeof synth.getVoices === 'function') {
    const voz = escolherVozPtBr(synth.getVoices());
    if (voz) utt.voice = voz;
  }
  utt.onend = () => {
    if (!ativo || ativo !== atual || ativo.geracao !== ger || ativo.pausado) return;
    if (ativo.idx + 1 < ativo.itens.length) {
      ativo.idx += 1;
      pintarBarra(ativo.ctrl);
      falarIndiceAtual(g);
    } else {
      pararNarrador();
    }
  };
  utt.onerror = (ev) => {
    if (!ativo || ativo !== atual || ativo.geracao !== ger) return;
    const err = ev && ev.error;
    if (err === 'canceled' || err === 'interrupted') return;
    if (ativo.idx + 1 < ativo.itens.length) {
      ativo.idx += 1;
      pintarBarra(ativo.ctrl);
      falarIndiceAtual(g);
    } else {
      pararNarrador();
    }
  };

  // Chamada síncrona no gesto do usuário (destravamento iOS/Android)
  synth.speak(utt);
}

/** Para a leitura ativa de forma limpa e cancela a fila do navegador. */
export function pararNarrador() {
  pararAudioApi();
  const prev = ativo;
  ativo = null;
  const g = (prev && prev.g) || globalThis;
  if (g && g.speechSynthesis && typeof g.speechSynthesis.cancel === 'function') {
    try { g.speechSynthesis.cancel(); } catch { /* ignora */ }
  }
  if (prev) {
    prev.geracao += 1;
    pintarBarra(prev.ctrl);
  }
  return Boolean(prev);
}

function iniciarLeituraPronta(ctrl, validos, g, manual = true) {
  if (vozTtsModo === 'desligado') {
    avisar('A leitura em voz alta está desligada nas configurações.', true);
    return false;
  }
  if (vozTtsModo !== 'api' && !narradorSuportado(g)) {
    avisar('Leitura por voz não disponível neste navegador.', true);
    return false;
  }

  pararAudioApi();
  const prev = ativo;
  ativo = null;
  if (g.speechSynthesis && typeof g.speechSynthesis.cancel === 'function') {
    try { g.speechSynthesis.cancel(); } catch { /* ignora */ }
  }
  if (prev && prev.ctrl !== ctrl) pintarBarra(prev.ctrl);

  ativo = { ctrl, itens: validos, idx: 0, pausado: false, geracao: 0, g, manual };
  pintarBarra(ctrl);
  falarIndiceAtual(g);
  return true;
}

/**
 * Inicia leitura síncrona (dentro do handler de clique para destravar áudio em iOS/Android).
 * `itens`: `[{ texto, turnoEl, bt }]`.
 */
export function iniciarLeitura(ctrl, itens, g = globalThis, { manual = true } = {}) {
  const validos = (Array.isArray(itens) ? itens : []).filter((x) => x && x.texto);
  if (!validos.length) {
    avisar('Não há texto falável nesta resposta.');
    return false;
  }
  if (vozTtsModo === null && estado.eu && !ehSoApps()) {
    return garantirConfigVoz(g).then(() => iniciarLeituraPronta(ctrl, validos, g, manual));
  }
  return iniciarLeituraPronta(ctrl, validos, g, manual);
}

function alternarPausa(ctrl) {
  if (!ativo || ativo.ctrl !== ctrl) return;
  const synth = ativo.g.speechSynthesis;
  const ctx = audioAtivo && audioAtivo.ctx;
  if (!ativo.pausado) {
    ativo.pausado = true;
    if (ctx && typeof ctx.suspend === 'function') {
      try { Promise.resolve(ctx.suspend()).catch(() => {}); } catch { /* ignora */ }
    }
    if (synth && typeof synth.pause === 'function') {
      try { synth.pause(); } catch { /* ignora */ }
    }
    pintarBarra(ctrl);
  } else {
    ativo.pausado = false;
    pintarBarra(ctrl);
    if (ctx && typeof ctx.resume === 'function') {
      try { Promise.resolve(ctx.resume()).catch(() => {}); return; } catch { /* cai no restart */ }
    }
    if (synth && synth.paused && typeof synth.resume === 'function') {
      try { synth.resume(); return; } catch { /* cai no restart do pedaço atual */ }
    }
    if (synth && typeof synth.cancel === 'function') {
      try { synth.cancel(); } catch { /* ignora */ }
    }
    falarIndiceAtual(ativo.g);
  }
}

function ciclarVelocidade(ctrl) {
  velocidadeAtual = proximaVelocidade(velocidadeAtual);
  if (!ativo || ativo.ctrl !== ctrl) return;
  pintarBarra(ctrl);
  if (!ativo.pausado) {
    const synth = ativo.g.speechSynthesis;
    if (synth && typeof synth.cancel === 'function') {
      try { synth.cancel(); } catch { /* ignora */ }
    }
    falarIndiceAtual(ativo.g);
  }
}

function pularFrase(ctrl) {
  if (!ativo || ativo.ctrl !== ctrl) return;
  if (ativo.idx + 1 >= ativo.itens.length) {
    pararNarrador();
    return;
  }
  ativo.idx += 1;
  ativo.pausado = false;
  const synth = ativo.g.speechSynthesis;
  if (synth && typeof synth.cancel === 'function') {
    try { synth.cancel(); } catch { /* ignora */ }
  }
  pintarBarra(ctrl);
  falarIndiceAtual(ativo.g);
}

// ---------------------------------------------------------------------------
// Integração com Conversa (rodapé de cada .turno-agente + item "Ler tudo" no ⋯)
// ---------------------------------------------------------------------------

export function enriquecerTurnosNarrador(c, g = globalThis) {
  if (!c || !c.lt || !c.n3aNarrador) return 0;
  let adicionados = 0;
  for (const turno of c.lt.querySelectorAll('.turno-agente')) {
    const corpo = turno.querySelector('.turno-corpo');
    const prosa = turno.querySelector('.prosa');
    if (!corpo || !prosa) continue;
    if (corpo.querySelector('.n3a-turno-rodape')) continue;

    const bt = h('button.botao.fantasma.icone.n3a-narrar-turno', {
      type: 'button',
      'data-acao': 'narrar-turno',
      'aria-pressed': 'false',
      'aria-label': 'Ouvir esta resposta',
      title: 'Ouvir esta resposta',
    }, iconeAltoFalante());

    bt.addEventListener('click', (e) => {
      e.stopPropagation();
      // Se já está lendo este mesmo turno, o segundo clique para
      if (ativo && ativo.ctrl === c.n3aNarrador && ativo.itens[ativo.idx] && ativo.itens[ativo.idx].bt === bt) {
        pararNarrador();
        return;
      }
      const texto = extrairTextoFalavel(prosa);
      const frases = fatiarFrases(texto);
      const itens = frases.map((f) => ({ texto: f, turnoEl: turno, bt }));
      iniciarLeitura(c.n3aNarrador, itens, g);
    });

    corpo.append(h('div.n3a-turno-rodape', bt));
    adicionados += 1;
  }
  return adicionados;
}

export function lerTodaConversa(c, g = globalThis) {
  if (!c || !c.lt || !c.n3aNarrador) return false;
  enriquecerTurnosNarrador(c, g);
  const itens = [];
  for (const turno of c.lt.querySelectorAll('.turno-agente')) {
    const prosa = turno.querySelector('.prosa');
    const bt = turno.querySelector('button[data-acao="narrar-turno"]');
    if (!prosa) continue;
    const texto = extrairTextoFalavel(prosa);
    for (const f of fatiarFrases(texto)) {
      itens.push({ texto: f, turnoEl: turno, bt });
    }
  }
  if (!itens.length) {
    avisar('Nenhuma resposta com texto para ler nesta conversa.');
    return false;
  }
  return iniciarLeitura(c.n3aNarrador, itens, g);
}

/** Liga o narrador a uma instância de `Conversa` (idempotente). */
export function ligarNarrador(c, g = globalThis) {
  if (!c || c.n3aNarrador) return false;
  garantirCssNarrador();
  garantirOuvintesGlobais();

  const status = h('span.n3a-narrador-status', { 'aria-live': 'polite' }, 'Lendo');
  const btPausar = h('button.botao.pequeno.n3a-narrador-bt', {
    type: 'button',
    'data-acao': 'narrar-pausar',
    'aria-pressed': 'false',
    'aria-label': 'Pausar leitura',
  }, iconePausar(), h('span', 'Pausar'));
  const btVel = h('button.botao.pequeno.n3a-narrador-bt', {
    type: 'button',
    'data-acao': 'narrar-velocidade',
    'aria-label': `Velocidade ${formatarVelocidade(velocidadeAtual)}. Trocar velocidade`,
    title: 'Alterar velocidade da leitura',
  }, formatarVelocidade(velocidadeAtual));
  const btPular = h('button.botao.pequeno.n3a-narrador-bt', {
    type: 'button',
    'data-acao': 'narrar-pular',
    'aria-label': 'Pular frase',
  }, iconePular(), h('span', 'Pular'));
  const btParar = h('button.botao.pequeno.perigo.n3a-narrador-bt', {
    type: 'button',
    'data-acao': 'narrar-parar',
    'aria-label': 'Parar leitura',
  }, iconeParar(), h('span', 'Parar'));

  const bar = h('div.n3a-narrador-bar', {
    hidden: true,
    role: 'region',
    'aria-label': 'Narrador da conversa',
    'data-n3a-narrador': '1',
  },
    h('div.n3a-narrador-info', iconeAltoFalante(), status),
    h('div.n3a-narrador-controles', btPausar, btVel, btPular, btParar),
  );

  const ctrl = { c, bar, status, btPausar, btVel, btPular, btParar, obs: null };
  c.n3aNarrador = ctrl;

  btPausar.addEventListener('click', () => alternarPausa(ctrl));
  btVel.addEventListener('click', () => ciclarVelocidade(ctrl));
  btPular.addEventListener('click', () => pularFrase(ctrl));
  btParar.addEventListener('click', () => pararNarrador());

  if (c.rodape) {
    inserirAntes(c.rodape, bar, c.rodape.firstChild);
  } else if (c.raiz) {
    c.raiz.append(bar);
  }

  // Item "Ler tudo (esta conversa)" no menu ⋯ da conversa
  if (c.menu) {
    const btMenuLer = botao('Ler tudo (esta conversa)', {
      classe: 'fantasma',
      role: 'menuitem',
      'data-acao': 'narrar-tudo',
    }, () => {
      if (typeof c.fecharMenu === 'function') c.fecharMenu();
      lerTodaConversa(c, g);
    });
    inserirAntes(c.menu, btMenuLer, c.btMenuParar);
    ctrl.btMenuLer = btMenuLer;
  }

  enriquecerTurnosNarrador(c, g);
  void garantirConfigVoz(g);

  const vistosAbertura = new WeakSet();
  const divisoresVistos = new WeakSet();
  const jaAutoLidos = new WeakSet();
  if (c.lt) {
    for (const t of c.lt.querySelectorAll('.turno-agente')) vistosAbertura.add(t);
    for (const d of c.lt.querySelectorAll('.divisor-turno')) divisoresVistos.add(d);
  }

  const tentarAutoLerNovoTurno = () => {
    if (!c.lt) return;
    let ultimoDivisorNovo = null;
    for (const d of c.lt.querySelectorAll('.divisor-turno')) {
      if (!divisoresVistos.has(d)) {
        divisoresVistos.add(d);
        ultimoDivisorNovo = d;
      }
    }
    if (!ultimoDivisorNovo || !autoLerRespostas || vozTtsModo === 'desligado') return;
    if (ativo && ativo.manual) return;
    if (c.raiz && !vistaVisivel(c.raiz)) return;
    const filhos = [...(c.lt.children || c.lt.childNodes || [])];
    const idxDiv = filhos.indexOf(ultimoDivisorNovo);
    if (idxDiv <= 0) return;
    let turno = null;
    for (let i = idxDiv - 1; i >= 0; i--) {
      const el = filhos[i];
      if (!el || !el.classList) continue;
      if (el.classList.contains('turno-agente')) { turno = el; break; }
      if (el.classList.contains('divisor-turno') || el.classList.contains('balao')) break;
    }
    if (!turno || vistosAbertura.has(turno) || jaAutoLidos.has(turno)) return;
    const prosa = turno.querySelector('.prosa');
    if (!prosa || (prosa.classList && prosa.classList.contains('ativa'))) return;
    const texto = extrairTextoFalavel(prosa);
    const frases = fatiarFrases(texto);
    if (!frases.length) return;
    jaAutoLidos.add(turno);
    const bt = turno.querySelector('button[data-acao="narrar-turno"]');
    iniciarLeitura(c.n3aNarrador, frases.map((f) => ({ texto: f, turnoEl: turno, bt })), g, { manual: false });
  };

  const MO = (g && g.MutationObserver) || (typeof MutationObserver === 'function' ? MutationObserver : null);
  if (c.lt && MO) {
    ctrl.obs = new MO(() => {
      enriquecerTurnosNarrador(c, g);
      tentarAutoLerNovoTurno();
    });
    ctrl.obs.observe(c.lt, { childList: true });
  }

  if (Array.isArray(c.desligar)) {
    c.desligar.push(() => {
      if (ctrl.obs) { ctrl.obs.disconnect(); ctrl.obs = null; }
      if (ativo && ativo.ctrl === ctrl) pararNarrador();
    });
  }

  return true;
}
