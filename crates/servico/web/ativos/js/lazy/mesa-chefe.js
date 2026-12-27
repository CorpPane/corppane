// Modo Mesa do Chefe · briefing contínuo por voz (TTS) + escuta mãos livres (VAD) + janela de
// 3 s para cancelar ou trocar destino (responder dúvida, chat, marcar conferido ou mandar pra Caixa).
// 100% lazy (0 B na Faixa 1). CSP C-8 / Trusted Types: só h(), createElementNS, textContent e revelarEm.
// W-95 / PS-C2: parada limpa em estado-limpo, area-trocada, pagehide e fechamento.

import { h, botao, limpar } from '../dom.js';
import { api, chamar, novaChave, enc, ErroApi, mensagemAmigavel } from '../api.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { criarAvatar } from '../avatar.js';
import { estado, emitir, ouvir, logado, ehSoApps, podeEscrever } from '../estado.js';
import { txt, tempoRelativo } from '../util.js';
import {
  tocarViaApiOuNavegador, pararNarrador, garantirConfigVoz, VELOCIDADES, formatarVelocidade, proximaVelocidade,
} from './n3a-narrador.js';
import { escolherMime, transcrever } from './n3a-ditado.js';
import {
  ESCOPOS_MESA, coletarFilaMesa, montarRoteiroFalado, montarResumoEncerramento, interpretarFalaChefe,
} from './mesa-chefe-motor.js';
import { vincularArquivosNaDuvida } from './n3a-conversa.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

export const CONFIRMAR_MS_PADRAO = 3000;
export const SILENCIO_FIM_MS = 2000;
export const ESPERA_INICIO_FALA_MS = 7500;
export const RESPIRO_POS_TTS_MS = 380;
export const LIMIAR_RMS_FALA = 0.025;
export const FALA_MIN_MS = 240;
export const GRAVACAO_MAX_MS = 3 * 60 * 1000;
export const TAMANHO_MAX_AUDIO = 15 * 1024 * 1024;

let cssInjetado = false;
let cascaLigada = false;
let instanciaAtiva = null;

/** Escopo padrão da fila (ajustável conforme decisão de produto). */
let escopoPadrao = ESCOPOS_MESA.DUVIDAS_CONCLUIDOS;

export function definirEscopoPadraoMesa(escopo) {
  if (Object.values(ESCOPOS_MESA).includes(escopo)) escopoPadrao = escopo;
}

export function garantirCssMesaChefe(doc = typeof document !== 'undefined' ? document : null) {
  if (cssInjetado || !doc || !doc.head) return;
  if (doc.getElementById('css-lazy-mesa-chefe')) {
    cssInjetado = true;
    return;
  }
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  cssInjetado = true;
  const link = h('link', {
    id: 'css-lazy-mesa-chefe',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/mesa-chefe.css', import.meta.url).href,
  });
  doc.head.append(link);
}

function criarSvg(caminhos, tam = 18, cls = 'icone-svg') {
  if (typeof document === 'undefined' || typeof document.createElementNS !== 'function') {
    return h('span', { 'aria-hidden': 'true' });
  }
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', String(tam));
  svg.setAttribute('height', String(tam));
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', cls);
  for (const d of caminhos) {
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', d);
    svg.append(p);
  }
  return svg;
}

const iconeMesa = (tam = 18) => criarSvg([
  'M4 13a8 8 0 0 1 16 0',
  'M4 13v5a2 2 0 0 0 2 2h1v-7H4z',
  'M20 13v5a2 2 0 0 1-2 2h-1v-7h3z',
  'M12 19v2',
], tam);

const iconeMic = (tam = 20) => criarSvg([
  'M12 3a3 3 0 0 0-3 3v6a3 3 0 0 0 6 0V6a3 3 0 0 0-3-3z',
  'M19 10v2a7 7 0 0 1-14 0v-2',
  'M12 19v3',
  'M8 22h8',
], tam);

const iconeTocar = (tam = 18) => criarSvg(['M7 5l12 7-12 7V5z'], tam);
const iconePausar = (tam = 18) => criarSvg(['M8 5v14', 'M16 5v14'], tam);
const iconeRepetir = (tam = 16) => criarSvg(['M3 12a9 9 0 1 0 3-6.7L3 8', 'M3 3v5h5'], tam);
const iconePular = (tam = 16) => criarSvg(['M5 5l9 7-9 7V5z', 'M19 5v14'], tam);
const iconeFechar = (tam = 18) => criarSvg(['M6 6l12 12', 'M18 6L6 18'], tam);
const iconeCaixa = (tam = 16) => criarSvg(['M4 4h16v16H4z', 'M4 13h5l2 3h2l2-3h5'], tam);

function souPessoa() {
  return Boolean(estado.eu && (!estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa') && !ehSoApps());
}

/** Calcula RMS normalizado [0..1] de um buffer Uint8Array de domínio do tempo (128 = silêncio). */
export function calcularRmsTempo(amostras) {
  if (!amostras || !amostras.length) return 0;
  let soma = 0;
  for (let i = 0; i < amostras.length; i++) {
    const v = (amostras[i] - 128) / 128;
    soma += v * v;
  }
  return Math.sqrt(soma / amostras.length);
}

/** Contagem rápida para o selo na barra lateral (sem abrir a Mesa). */
export function contarPendenciasMesa(orqEstado = estado.orqEstado) {
  const { itens } = coletarFilaMesa({
    orqEstado,
    sessoes: estado.sessoes,
    escopo: escopoPadrao,
  });
  return itens.length;
}

function atualizarBadgesMesa(doc = typeof document !== 'undefined' ? document : null) {
  if (!doc || typeof doc.getElementById !== 'function') return;
  const n = logado() && !ehSoApps() ? contarPendenciasMesa() : 0;
  for (const id of ['contador-mesa-chefe', 'mob-cont-mesa-chefe']) {
    const el = doc.getElementById(id);
    if (!el) continue;
    el.textContent = String(n);
    el.hidden = n <= 0;
  }
}

/**
 * Controlador principal da sessão da Mesa do Chefe.
 * Aceita dependências injetáveis para testes unitários e Playwright sem hardware de áudio.
 */
export class ControladorMesaChefe {
  constructor(opcoes = {}) {
    this.doc = opcoes.doc || (typeof document !== 'undefined' ? document : null);
    this.g = opcoes.g || globalThis;
    this.escopo = opcoes.escopo || escopoPadrao;
    this.confirmarMs = Number.isFinite(opcoes.confirmarMs) ? opcoes.confirmarMs : CONFIRMAR_MS_PADRAO;
    this.silencioFimMs = Number.isFinite(opcoes.silencioFimMs) ? opcoes.silencioFimMs : SILENCIO_FIM_MS;
    this.esperaInicioMs = Number.isFinite(opcoes.esperaInicioMs) ? opcoes.esperaInicioMs : ESPERA_INICIO_FALA_MS;
    this.respiroPosTtsMs = Number.isFinite(opcoes.respiroPosTtsMs) ? opcoes.respiroPosTtsMs : RESPIRO_POS_TTS_MS;

    this.falarFn = opcoes.falarFn || null;
    this.pararFalaFn = opcoes.pararFalaFn || (() => pararNarrador());
    this.transcreverFn = opcoes.transcreverFn || ((blob, mime, opts) => transcrever(blob, mime, opts));
    this.carregarDadosFn = opcoes.carregarDadosFn || null;
    this.despacharFn = opcoes.despacharFn || null;
    this.aoFechar = opcoes.aoFechar || (() => {});

    this.aberto = false;
    this.maosLivres = true;
    this.modo3d = Boolean(opcoes.modo3d ?? true);
    this.palco3d = null;
    this.carregando3d = false;
    this.micNivel = 0;
    this.velocidade = 1;
    this.fase = 'ocioso'; // ocioso | carregando | falando | escutando | aguardando | transcrevendo | confirmando | enviando | pausado | erro
    this.mensagemErro = '';

    this.itens = [];
    this.contagens = { duvidas: 0, concluidos: 0, esperandoOk: 0, subir: 0, envios: 0 };
    this.chaveAtual = '';
    this.tratados = new Set();
    this.pulados = new Set();
    this.historico = [];

    this.confirmacao = null; // { interpretacao, itemAlvo, texto, editando, restanteMs, timer, tick }
    this.gravacao = null; // { rec, fluxo, audioCtx, analisador, blocos, bytes, mime, timerVad, inicio, detectouFala, falaAcumMs, ultimaFalaEm, esperandoStop, descartar }
    this.geracaoFala = 0;
    this.timerProximo = null;
    this.ctlRede = null;
    this.carregandoEmVoo = false;
    this.ultimoFoco = null;

    this.elRaiz = null;
    this.canvasMic = null;
    this.elProgConfirmar = null;
    this.elTempoConfirmar = null;
    this.onKeyDown = (e) => this.tratarTecla(e);
    this.unsubs = [];
  }

  itemAtual() {
    if (!this.itens.length) return null;
    if (this.chaveAtual) {
      const achado = this.itens.find((it) => it.chave === this.chaveAtual);
      if (achado) return achado;
    }
    return this.itens[0] || null;
  }

  abrir(origemEl = null) {
    if (!this.doc || !this.doc.body) return null;
    if (this.aberto && this.elRaiz) {
      this.render();
      return this.elRaiz;
    }
    garantirCssMesaChefe(this.doc);
    this.ultimoFoco = origemEl || this.doc.activeElement || null;
    this.aberto = true;
    this.fase = 'carregando';
    this.mensagemErro = '';

    const raiz = h('div.mc-overlay', {
      id: 'mesa-chefe-palco',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-labelledby': 'mc-titulo',
      'data-mc-fase': this.fase,
    });
    this.elRaiz = raiz;
    this.doc.body.append(raiz);
    if (this.doc.documentElement) this.doc.documentElement.classList.add('trava-rolagem');
    this.doc.addEventListener('keydown', this.onKeyDown);

    this.unsubs = [
      ouvir('orq-estado', () => { if (this.aberto) this.recarregarSilencioso(); }),
      ouvir('n3a-porti', () => { if (this.aberto) this.recarregarSilencioso(); }),
      ouvir('sessao', () => { if (this.aberto) this.recarregarSilencioso(); }),
      ouvir('estado-limpo', () => this.fechar({ silencioso: true })),
      ouvir('area-trocada', () => this.fechar({ silencioso: true })),
    ];

    this.render();
    this.carregarFila({ iniciar: false });
    const btSair = raiz.querySelector('[data-acao="mc-fechar"]');
    if (btSair && typeof btSair.focus === 'function') btSair.focus();
    return raiz;
  }

  fechar({ silencioso = false } = {}) {
    if (!this.aberto) return;
    this.aberto = false;
    this.pararTudo();
    for (const u of this.unsubs) {
      try { if (typeof u === 'function') u(); } catch { /* ignora */ }
    }
    this.unsubs = [];
    if (this.doc) {
      this.doc.removeEventListener('keydown', this.onKeyDown);
      if (this.doc.documentElement) this.doc.documentElement.classList.remove('trava-rolagem');
    }
    if (this.elRaiz) {
      this.elRaiz.remove();
      this.elRaiz = null;
    }
    if (this.palco3d) {
      try { this.palco3d.destruir(); } catch { /* ignora */ }
      this.palco3d = null;
    }
    this.carregando3d = false;
    if (!silencioso && this.ultimoFoco && this.ultimoFoco.isConnected && typeof this.ultimoFoco.focus === 'function') {
      try { this.ultimoFoco.focus(); } catch { /* ignora */ }
    }
    this.ultimoFoco = null;
    this.aoFechar();
  }

  pararTudo() {
    this.geracaoFala += 1;
    clearTimeout(this.timerProximo);
    this.timerProximo = null;
    this.cancelarConfirmacao({ silencioso: true });
    this.pararGravacaoInterna({ descartar: true });
    if (this.ctlRede) {
      try { this.ctlRede.abort(); } catch { /* ignora */ }
      this.ctlRede = null;
    }
    try { this.pararFalaFn(); } catch { /* ignora */ }
  }

  tratarTecla(e) {
    if (!this.aberto) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      if (this.confirmacao) {
        this.cancelarConfirmacao();
      } else {
        this.fechar();
      }
      return;
    }
    const alvo = e.target;
    const emCampo = alvo && (alvo.tagName === 'INPUT' || alvo.tagName === 'TEXTAREA' || alvo.tagName === 'SELECT' || alvo.isContentEditable);
    if (emCampo) return;
    if (e.code === 'Space' || e.key === ' ') {
      e.preventDefault();
      if (this.fase === 'escutando') this.encerrarEscutaETranscrever();
      else if (this.fase === 'falando') this.interromperEFalar();
      else if (this.fase === 'confirmando') this.confirmarAgora();
      else this.iniciarEscuta();
    }
  }

  async carregarDadosBrutos(sinal) {
    if (this.carregarDadosFn) return this.carregarDadosFn({ area: estado.areaAtiva || '', sinal });
    const area = estado.areaAtiva || '';
    const [resDuv, resOrq, resEq, resEnv] = await Promise.all([
      chamar(`/api/v1/por-ti/duvidas${area ? `?area=${enc(area)}` : ''}`, { sinal }).catch(() => ({ dados: { duvidas: [] } })),
      api.orqEstado(area, '', '', sinal).catch(() => ({ dados: estado.orqEstado || {} })),
      api.orqEquipe(sinal).catch(() => ({ dados: { funcionarios: [] } })),
      this.escopo === ESCOPOS_MESA.TUDO_PORTI || this.escopo === ESCOPOS_MESA.DUVIDAS_CONCLUIDOS
        ? chamar(`/api/v1/por-ti/envios${area ? `?area=${enc(area)}` : ''}`, { sinal }).catch(() => ({ dados: { envios: [] } }))
        : Promise.resolve({ dados: { envios: [] } }),
    ]);
    if (resOrq && resOrq.dados && typeof resOrq.dados === 'object') {
      estado.orqEstado = resOrq.dados;
    }
    const funcs = (resEq && resEq.dados && (resEq.dados.funcionarios || resEq.dados.equipe)) || [];
    return {
      duvidasV1: (resDuv && resDuv.dados && resDuv.dados.duvidas) || [],
      orqEstado: (resOrq && resOrq.dados) || estado.orqEstado || {},
      sessoes: estado.sessoes,
      funcionarios: Array.isArray(funcs) ? funcs : [],
      enviosV1: (resEnv && resEnv.dados && resEnv.dados.envios) || [],
    };
  }

  async carregarFila({ iniciar = false, silencioso = false } = {}) {
    if (this.carregandoEmVoo) return;
    this.carregandoEmVoo = true;
    if (!silencioso) {
      this.fase = 'carregando';
      this.mensagemErro = '';
      this.render();
    }
    const ctl = typeof AbortController === 'function' ? new AbortController() : null;
    this.ctlRede = ctl;
    try {
      const brutos = await this.carregarDadosBrutos(ctl ? ctl.signal : undefined);
      if (!this.aberto) return;
      const antesAtual = this.chaveAtual;
      const { itens, contagens } = coletarFilaMesa({
        ...brutos,
        escopo: this.escopo,
        tratados: this.tratados,
        pulados: this.pulados,
      });
      this.itens = itens;
      this.contagens = contagens;
      if (antesAtual && itens.some((x) => x.chave === antesAtual)) {
        this.chaveAtual = antesAtual;
      } else {
        this.chaveAtual = itens[0] ? itens[0].chave : '';
      }
      atualizarBadgesMesa(this.doc);
      if (!silencioso) {
        this.fase = 'ocioso';
        this.render();
        if (iniciar) {
          await this.iniciarBriefing();
        }
      } else {
        this.render();
      }
    } catch (e) {
      if (!this.aberto || (e && e.name === 'AbortError')) return;
      if (!silencioso) {
        this.fase = 'erro';
        this.mensagemErro = mensagemAmigavel(e);
        this.render();
      }
    } finally {
      if (this.ctlRede === ctl) this.ctlRede = null;
      this.carregandoEmVoo = false;
    }
  }

  recarregarSilencioso() {
    if (this.fase === 'escutando' || this.fase === 'transcrevendo' || this.fase === 'confirmando' || this.fase === 'enviando') return;
    this.carregarFila({ iniciar: false, silencioso: true });
  }

  async iniciarBriefing() {
    if (!this.aberto) return;
    this.mensagemErro = '';
    const atual = this.itemAtual();
    if (!atual) {
      await this.falarTexto(montarResumoEncerramento(this.contagens), {
        aoTerminar: () => {
          if (!this.aberto) return;
          if (this.maosLivres) this.agendarEscutaPosTts();
          else {
            this.fase = 'ocioso';
            this.render();
          }
        },
      });
      return;
    }
    this.chaveAtual = atual.chave;
    const roteiro = montarRoteiroFalado(atual);
    await this.falarTexto(roteiro, {
      aoTerminar: () => {
        if (!this.aberto) return;
        if (this.maosLivres) this.agendarEscutaPosTts();
        else {
          this.fase = 'aguardando';
          this.render();
        }
      },
    });
  }

  async falarTexto(texto, { aoTerminar } = {}) {
    this.pararGravacaoInterna({ descartar: true });
    this.cancelarConfirmacao({ silencioso: true });
    clearTimeout(this.timerProximo);
    this.timerProximo = null;
    try { this.pararFalaFn(); } catch { /* ignora */ }

    const ger = ++this.geracaoFala;
    this.fase = 'falando';
    this.render();

    const concluir = () => {
      if (!this.aberto || this.geracaoFala !== ger) return;
      if (aoTerminar) aoTerminar();
    };

    if (this.falarFn) {
      try {
        await this.falarFn(texto, { velocidade: this.velocidade, aoFim: concluir });
      } catch (e) {
        if (!this.aberto || this.geracaoFala !== ger) return;
        this.fase = 'erro';
        this.mensagemErro = (e && e.message) || 'Falha na leitura por voz.';
        this.render();
      }
      return;
    }

    await garantirConfigVoz(this.g).catch(() => null);
    if (!this.aberto || this.geracaoFala !== ger) return;
    const res = await tocarViaApiOuNavegador(texto, {
      velocidade: this.velocidade,
      g: this.g,
      aoFim: concluir,
      aoErro: (msg) => {
        if (!this.aberto || this.geracaoFala !== ger) return;
        this.fase = 'aguardando';
        this.mensagemErro = msg || 'Leitura por voz indisponível. Você pode ler na tela e falar normalmente.';
        this.render();
      },
    });
    if (res && res.modo === 'desligado' && this.aberto && this.geracaoFala === ger) {
      this.fase = 'aguardando';
      this.render();
    }
  }

  agendarEscutaPosTts() {
    clearTimeout(this.timerProximo);
    this.timerProximo = setTimeout(() => {
      this.timerProximo = null;
      if (!this.aberto || this.fase === 'pausado') return;
      this.iniciarEscuta();
    }, this.respiroPosTtsMs);
  }

  interromperEFalar() {
    this.geracaoFala += 1;
    clearTimeout(this.timerProximo);
    this.timerProximo = null;
    try { this.pararFalaFn(); } catch { /* ignora */ }
    this.iniciarEscuta();
  }

  pausar() {
    this.geracaoFala += 1;
    clearTimeout(this.timerProximo);
    this.timerProximo = null;
    this.pararGravacaoInterna({ descartar: true });
    this.cancelarConfirmacao({ silencioso: true });
    try { this.pararFalaFn(); } catch { /* ignora */ }
    this.fase = 'pausado';
    this.render();
  }

  selecionarItem(chave, { falar = true } = {}) {
    const achado = this.itens.find((x) => x.chave === chave);
    if (!achado) return;
    this.chaveAtual = achado.chave;
    if (falar) this.iniciarBriefing();
    else this.render();
  }

  pularAtual({ falarProximo = true } = {}) {
    const atual = this.itemAtual();
    if (!atual) return;
    this.pulados.add(atual.chave);
    const restantes = this.itens.filter((x) => x.chave !== atual.chave);
    const prox = restantes.find((x) => !this.pulados.has(x.chave)) || restantes[0] || null;
    if (prox) {
      this.itens = [...restantes, { ...atual, pulado: true }];
      this.chaveAtual = prox.chave;
      if (falarProximo) this.iniciarBriefing();
      else this.render();
    } else {
      avisar('Este é o único item na fila.');
      this.fase = 'aguardando';
      this.render();
    }
  }

  // -------------------------------------------------------------------------
  // Microfone + VAD de silêncio (mãos livres ou toque para falar)
  // -------------------------------------------------------------------------
  async iniciarEscuta() {
    if (!this.aberto) return;
    if (!souPessoa() || !podeEscrever()) {
      avisar('Sem permissão de escrita nesta área para enviar respostas.', true);
      return;
    }
    this.geracaoFala += 1;
    clearTimeout(this.timerProximo);
    this.timerProximo = null;
    try { this.pararFalaFn(); } catch { /* ignora */ }
    this.cancelarConfirmacao({ silencioso: true });
    this.pararGravacaoInterna({ descartar: true });
    this.mensagemErro = '';

    const nav = this.g && this.g.navigator;
    if (!nav || !nav.mediaDevices || typeof nav.mediaDevices.getUserMedia !== 'function' || typeof this.g.MediaRecorder === 'undefined') {
      this.fase = 'aguardando';
      this.mensagemErro = 'Microfone indisponível neste navegador. Use o campo de texto abaixo.';
      this.render();
      return;
    }

    let fluxo;
    try {
      fluxo = await nav.mediaDevices.getUserMedia({
        audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
      });
    } catch (e) {
      this.fase = 'aguardando';
      this.mensagemErro = e && e.name === 'NotAllowedError'
        ? 'Microfone bloqueado: libere a permissão no navegador para usar a Mesa do Chefe.'
        : 'Não foi possível abrir o microfone.';
      this.render();
      return;
    }

    if (!this.aberto) {
      for (const tr of fluxo.getTracks()) tr.stop();
      return;
    }

    const mime = escolherMime((m) => this.g.MediaRecorder.isTypeSupported && this.g.MediaRecorder.isTypeSupported(m));
    let rec;
    try {
      rec = mime ? new this.g.MediaRecorder(fluxo, { mimeType: mime }) : new this.g.MediaRecorder(fluxo);
    } catch {
      rec = new this.g.MediaRecorder(fluxo);
    }

    const grav = {
      rec,
      fluxo,
      audioCtx: null,
      analisador: null,
      blocos: [],
      bytes: 0,
      mime: rec.mimeType || mime || 'audio/webm',
      timerVad: null,
      inicio: Date.now(),
      detectouFala: false,
      falaAcumMs: 0,
      ultimaFalaEm: 0,
      esperandoStop: null,
      descartar: false,
    };
    this.gravacao = grav;

    rec.ondataavailable = (ev) => {
      if (!ev || !ev.data || !ev.data.size) return;
      grav.blocos.push(ev.data);
      grav.bytes += ev.data.size;
      if (grav.bytes >= TAMANHO_MAX_AUDIO) this.encerrarEscutaETranscrever();
    };
    rec.onstop = () => {
      if (grav.esperandoStop) grav.esperandoStop();
    };

    try {
      const AC = this.g.AudioContext || this.g.webkitAudioContext;
      if (AC) {
        grav.audioCtx = new AC();
        const fonte = grav.audioCtx.createMediaStreamSource(fluxo);
        grav.analisador = grav.audioCtx.createAnalyser();
        grav.analisador.fftSize = 256;
        fonte.connect(grav.analisador);
      }
    } catch {
      grav.analisador = null;
    }

    this.fase = 'escutando';
    this.render();
    rec.start(400);

    const bufTempo = grav.analisador ? new Uint8Array(grav.analisador.fftSize) : null;
    const bufFreq = grav.analisador ? new Uint8Array(grav.analisador.frequencyBinCount) : null;
    const passoMs = 80;
    grav.timerVad = setInterval(() => {
      if (this.gravacao !== grav || !this.aberto) return;
      const agora = Date.now();
      if (agora - grav.inicio >= GRAVACAO_MAX_MS) {
        this.encerrarEscutaETranscrever();
        return;
      }
      if (grav.analisador && bufTempo && bufFreq) {
        grav.analisador.getByteTimeDomainData(bufTempo);
        grav.analisador.getByteFrequencyData(bufFreq);
        this.desenharMedidorMic(bufFreq);
        const rms = calcularRmsTempo(bufTempo);
        this.micNivel = Math.min(1, rms * 6);
        if (this.palco3d) this.palco3d.atualizarAudio({ micNivel: this.micNivel });
        if (this.maosLivres) {
          if (rms >= LIMIAR_RMS_FALA) {
            grav.falaAcumMs += passoMs;
            grav.ultimaFalaEm = agora;
            if (grav.falaAcumMs >= FALA_MIN_MS) grav.detectouFala = true;
          } else if (grav.detectouFala && agora - grav.ultimaFalaEm >= this.silencioFimMs) {
            this.encerrarEscutaETranscrever();
          } else if (!grav.detectouFala && agora - grav.inicio >= this.esperaInicioMs) {
            // Sem fala detectada após o briefing: solta o microfone sem gastar STT
            this.pararGravacaoInterna({ descartar: true });
            this.fase = 'aguardando';
            this.render();
          }
        }
      }
    }, passoMs);
  }

  desenharMedidorMic(dadosFreq) {
    const canvas = this.canvasMic;
    if (!canvas || typeof canvas.getContext !== 'function') return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    const cor = typeof getComputedStyle === 'function' ? getComputedStyle(canvas).color : '';
    ctx.fillStyle = cor || 'currentColor';
    const n = 16;
    const passo = Math.floor(dadosFreq.length / n) || 1;
    const larg = Math.max(3, Math.floor((canvas.width - (n - 1) * 3) / n));
    for (let i = 0; i < n; i++) {
      const v = dadosFreq[i * passo] / 255;
      const alt = Math.max(3, Math.round(v * canvas.height));
      ctx.fillRect(i * (larg + 3), Math.round((canvas.height - alt) / 2), larg, alt);
    }
  }

  pararGravacaoInterna({ descartar = false } = {}) {
    const grav = this.gravacao;
    if (!grav) return Promise.resolve(null);
    this.gravacao = null;
    grav.descartar = descartar;
    clearInterval(grav.timerVad);
    grav.timerVad = null;

    const soltar = () => {
      if (grav.fluxo) for (const tr of grav.fluxo.getTracks()) tr.stop();
      grav.fluxo = null;
      if (grav.audioCtx && typeof grav.audioCtx.close === 'function') {
        grav.audioCtx.close().catch(() => {});
      }
      grav.audioCtx = null;
      grav.analisador = null;
    };

    if (!grav.rec || grav.rec.state === 'inactive') {
      soltar();
      return Promise.resolve(descartar ? null : new Blob(grav.blocos, { type: grav.mime }));
    }

    return new Promise((ok) => {
      grav.esperandoStop = () => {
        grav.esperandoStop = null;
        soltar();
        ok(descartar ? null : new Blob(grav.blocos, { type: grav.mime }));
      };
      try {
        grav.rec.stop();
      } catch {
        soltar();
        ok(null);
      }
    });
  }

  async encerrarEscutaETranscrever() {
    const grav = this.gravacao;
    if (!grav) return;
    const mime = grav.mime;
    const blob = await this.pararGravacaoInterna({ descartar: false });
    if (!this.aberto) return;
    if (!blob || !blob.size) {
      this.fase = 'aguardando';
      this.render();
      return;
    }
    this.fase = 'transcrevendo';
    this.mensagemErro = '';
    this.render();
    try {
      const r = await this.transcreverFn(blob, mime, { idioma: 'pt-BR' });
      if (!this.aberto) return;
      const texto = String((r && r.texto) || '').trim();
      if (!texto) {
        this.fase = 'aguardando';
        this.mensagemErro = 'Não entendi fala nesse áudio. Tente falar de novo ou digite abaixo.';
        this.render();
        return;
      }
      this.processarTextoRecebido(texto);
    } catch (e) {
      if (!this.aberto || (e && e.name === 'AbortError')) return;
      this.fase = 'aguardando';
      this.mensagemErro = `Falha ao transcrever: ${mensagemAmigavel(e)}`;
      this.render();
    }
  }

  // -------------------------------------------------------------------------
  // Interpretação + janela de 3 segundos para cancelar / trocar destino
  // -------------------------------------------------------------------------
  processarTextoRecebido(texto, { forcarDestino = null } = {}) {
    const atual = this.itemAtual();
    const interp = forcarDestino === 'caixa'
      ? { acao: 'caixa', texto: String(texto || '').trim(), rotuloDestino: 'Mandar pedido para a Caixa' }
      : interpretarFalaChefe(texto, atual);

    if (interp.acao === 'vazio') {
      this.fase = 'aguardando';
      this.render();
      return;
    }
    if (interp.acao === 'repetir') {
      this.iniciarBriefing();
      return;
    }
    if (interp.acao === 'pular') {
      this.pularAtual({ falarProximo: true });
      return;
    }
    if (interp.acao === 'pausar') {
      this.pausar();
      return;
    }

    this.abrirConfirmacao(interp, atual);
  }

  abrirConfirmacao(interp, itemAlvo) {
    this.cancelarConfirmacao({ silencioso: true });
    const podeAutoEnviar = interp.acao !== 'bloqueado_clique';
    const conf = {
      interpretacao: interp,
      itemAlvo,
      texto: interp.texto,
      editando: false,
      totalMs: this.confirmarMs,
      restanteMs: this.confirmarMs,
      inicio: Date.now(),
      timer: null,
      tick: null,
    };
    this.confirmacao = conf;
    this.fase = 'confirmando';
    this.render();

    if (podeAutoEnviar && this.confirmarMs > 0) {
      conf.tick = setInterval(() => {
        if (this.confirmacao !== conf || conf.editando) return;
        conf.restanteMs = Math.max(0, conf.totalMs - (Date.now() - conf.inicio));
        if (this.elProgConfirmar) this.elProgConfirmar.value = conf.restanteMs;
        if (this.elTempoConfirmar) {
          this.elTempoConfirmar.textContent = `${Math.ceil(conf.restanteMs / 1000)} s`;
        }
        if (this.palco3d && conf.totalMs > 0) {
          this.palco3d.atualizarAudio({ confirmarProgresso: conf.restanteMs / conf.totalMs });
        }
      }, 100);
      conf.timer = setTimeout(() => {
        if (this.confirmacao === conf && !conf.editando) this.confirmarAgora();
      }, this.confirmarMs);
    }
  }

  pausarContagemConfirmacao() {
    const conf = this.confirmacao;
    if (!conf) return;
    conf.editando = true;
    clearTimeout(conf.timer);
    clearInterval(conf.tick);
    conf.timer = null;
    conf.tick = null;
    this.render();
  }

  trocarDestinoParaCaixa() {
    const conf = this.confirmacao;
    if (!conf) return;
    const texto = String(conf.texto || '').trim();
    if (!texto) return;
    this.abrirConfirmacao({
      acao: 'caixa',
      texto,
      rotuloDestino: 'Mandar pedido para a Caixa',
    }, null);
  }

  cancelarConfirmacao({ silencioso = false } = {}) {
    const conf = this.confirmacao;
    if (!conf) return;
    clearTimeout(conf.timer);
    clearInterval(conf.tick);
    this.confirmacao = null;
    if (!silencioso) {
      this.fase = 'aguardando';
      avisar('Envio cancelado.');
      this.render();
    }
  }

  async confirmarAgora() {
    const conf = this.confirmacao;
    if (!conf) return;
    if (conf.interpretacao.acao === 'bloqueado_clique') {
      avisar('Aprovação de subida ou envio exige clique na tela.', true);
      return;
    }
    clearTimeout(conf.timer);
    clearInterval(conf.tick);
    this.confirmacao = null;

    const acao = conf.interpretacao.acao;
    const texto = String(conf.texto || '').trim();
    const item = conf.itemAlvo;
    const interp = { ...conf.interpretacao, texto };

    this.fase = 'enviando';
    this.mensagemErro = '';
    this.render();

    try {
      const resumoAcao = await this.executarDespacho(interp, item);
      if (!this.aberto) return;
      this.historico.unshift({
        em: new Date().toISOString(),
        acao,
        rotulo: resumoAcao,
        texto: texto.slice(0, 180),
      });
      if (this.historico.length > 30) this.historico.length = 30;

      // Se tratou o item atual, remove da fila imediatamente (otimista)
      if (item && acao !== 'caixa') {
        this.tratados.add(item.chave);
        this.itens = this.itens.filter((x) => x.chave !== item.chave);
        this.chaveAtual = this.itens[0] ? this.itens[0].chave : '';
        emitir('orq-estado');
        emitir('n3a-porti');
        emitir('contador');
        atualizarBadgesMesa(this.doc);
      }

      avisar(resumoAcao);
      this.render();

      // Continua automaticamente o briefing no próximo item (ou volta a aguardar na fila vazia)
      clearTimeout(this.timerProximo);
      this.timerProximo = setTimeout(() => {
        this.timerProximo = null;
        if (!this.aberto || this.fase === 'pausado') return;
        if (this.itens.length > 0 && acao !== 'caixa') {
          this.iniciarBriefing();
        } else if (this.itens.length === 0 && acao !== 'caixa') {
          this.iniciarBriefing();
        } else {
          this.fase = 'aguardando';
          this.render();
        }
      }, 450);
    } catch (e) {
      if (!this.aberto) return;
      this.mensagemErro = `Não foi possível enviar: ${mensagemAmigavel(e)}`;
      // Mantém a confirmação em edição para não perder o que a pessoa falou
      this.confirmacao = {
        interpretacao: interp,
        itemAlvo: item,
        texto,
        editando: true,
        totalMs: this.confirmarMs,
        restanteMs: 0,
        inicio: Date.now(),
        timer: null,
        tick: null,
      };
      this.fase = 'confirmando';
      this.render();
    }
  }

  async executarDespacho(interp, item) {
    if (this.despacharFn) return this.despacharFn(interp, item);

    if (interp.acao === 'caixa') {
      await api.orqCriarItem({
        texto: interp.texto,
        area: estado.areaAtiva || undefined,
      });
      return 'Enviado para a Caixa';
    }

    if (!item) throw new ErroApi(400, { codigo: 'mesa.sem_item', mensagem: 'Nenhum item selecionado.' });

    if (interp.acao === 'responder_duvida_opcao' || interp.acao === 'responder_duvida_texto') {
      const corpoExtra = interp.acao === 'responder_duvida_opcao' && interp.opcaoId
        ? { opcoes: [interp.opcaoId] }
        : { texto: interp.texto };
      if (item.origemApi === 'v1') {
        const corpo = { ...corpoExtra, origem_entrada: 'app' };
        if (typeof item.resumoS24 === 'string') corpo.resumo = item.resumoS24;
        if (typeof item.vistoAteEventoId === 'string') corpo.visto_ate_evento_id = item.vistoAteEventoId;
        await chamar(`/api/v1/por-ti/duvidas/${enc(item.id)}/responder`, {
          metodo: 'POST',
          corpo,
          chave: novaChave(),
        });
      } else {
        await api.orqResponderDuvida(item.id, {
          resposta: interp.acao === 'responder_duvida_opcao' ? (interp.opcaoRotulo || interp.texto) : interp.texto,
        });
      }
      return `Dúvida de ${item.nome} respondida`;
    }

    if (interp.acao === 'conferir') {
      const cidNum = Number(item.conversaId);
      if (!Number.isInteger(cidNum) || cidNum <= 0) {
        throw new ErroApi(400, { codigo: 'mesa.conversa_invalida', mensagem: 'Conversa inválida para conferir.' });
      }
      await chamar('/api/orq/conversas/conferir-todas', {
        metodo: 'POST',
        corpo: { ids: [cidNum] },
        chave: novaChave(),
      });
      return `${item.nome} marcado como conferido`;
    }

    if (interp.acao === 'responder_chat') {
      const cidNum = Number(item.conversaId);
      let enviou = false;
      if (item.sessao) {
        try {
          await chamar(`/api/v1/sessoes/${enc(item.sessao)}/mensagens`, {
            metodo: 'POST',
            corpo: { texto: interp.texto },
            chave: novaChave(),
          });
          enviou = true;
        } catch (e) {
          if (!(e instanceof ErroApi && (e.status === 404 || e.status === 409))) throw e;
        }
      }
      if (!enviou) {
        if (Number.isInteger(cidNum) && cidNum > 0) {
          await api.orqCriarItem({
            texto: interp.texto,
            conversa: cidNum,
            area: item.area || estado.areaAtiva || undefined,
          });
        } else {
          await api.orqCriarItem({
            texto: interp.texto,
            area: item.area || estado.areaAtiva || undefined,
          });
        }
      }
      if (item.tipo === 'concluido' && Number.isInteger(cidNum) && cidNum > 0) {
        chamar('/api/orq/conversas/conferir-todas', {
          metodo: 'POST',
          corpo: { ids: [cidNum] },
          chave: novaChave(),
        }).catch(() => {});
      }
      return `Resposta enviada no chat de ${item.nome}`;
    }

    throw new ErroApi(400, { codigo: 'mesa.acao_desconhecida', mensagem: 'Ação não suportada.' });
  }

  // -------------------------------------------------------------------------
  // Renderização acessível (claro/escuro, 360px..1440px, zero estilo inline)
  // -------------------------------------------------------------------------
  rotuloFase() {
    switch (this.fase) {
      case 'carregando': return 'Carregando fila…';
      case 'falando': return 'Agente falando';
      case 'escutando': return 'Ouvindo você…';
      case 'transcrevendo': return 'Transcrevendo fala…';
      case 'confirmando': return 'Confirmando envio';
      case 'enviando': return 'Enviando resposta…';
      case 'pausado': return 'Em pausa';
      case 'erro': return 'Atenção';
      case 'aguardando': return 'Aguardando tua resposta';
      default: return this.itens.length ? `${this.itens.length} na mesa` : 'Fila livre';
    }
  }

  alternarModo3d() {
    this.modo3d = !this.modo3d;
    if (!this.modo3d && this.palco3d) {
      try { this.palco3d.destruir(); } catch { /* ignora */ }
      this.palco3d = null;
    }
    this.render();
  }

  garantirPalco3d() {
    if (!this.modo3d || !this.aberto) return null;
    if (this.palco3d) {
      const prog = this.confirmacao && this.confirmacao.totalMs > 0
        ? this.confirmacao.restanteMs / this.confirmacao.totalMs
        : 0;
      this.palco3d.atualizarEstado({
        itens: this.itens,
        chaveAtual: this.chaveAtual,
        fase: this.fase,
        micNivel: this.fase === 'escutando' ? this.micNivel : 0,
        confirmarProgresso: prog,
      });
      return this.palco3d.el;
    }
    if (!this.carregando3d) {
      this.carregando3d = true;
      import('./mesa-chefe-3d.js').then((m) => {
        this.carregando3d = false;
        if (!this.aberto || !this.modo3d || this.palco3d) return;
        this.palco3d = m.criarPalcoMesa3D({
          doc: this.doc,
          g: this.g,
          aoSelecionarItem: (chave) => this.selecionarItem(chave, { falar: true }),
          aoClicarAtivo: () => {
            if (this.fase === 'falando') this.pausar();
            else this.iniciarBriefing();
          },
          aoClicarMic: () => {
            if (this.fase === 'escutando') this.encerrarEscutaETranscrever();
            else if (this.fase === 'falando') this.interromperEFalar();
            else this.iniciarEscuta();
          },
        });
        this.render();
      }).catch(() => {
        this.carregando3d = false;
      });
    }
    return null;
  }

  render() {
    if (!this.elRaiz) return;
    this.elRaiz.setAttribute('data-mc-fase', this.fase);
    this.canvasMic = null;
    this.elProgConfirmar = null;
    this.elTempoConfirmar = null;

    const atual = this.itemAtual();

    const bt3d = botao(this.modo3d ? 'Modo 3D: ligado' : 'Modo 3D', {
      classe: 'pequeno mc-bt-3d',
      'aria-pressed': this.modo3d ? 'true' : 'false',
      'data-acao': 'mc-modo-3d',
      title: 'Mostrar ou ocultar o escritório 3D interativo com a fila de agentes',
    }, () => this.alternarModo3d());

    // Cabeçalho
    const btModo = botao(this.maosLivres ? 'Mãos livres' : 'Toque pra falar', {
      classe: 'pequeno mc-bt-modo',
      'aria-pressed': this.maosLivres ? 'true' : 'false',
      'data-acao': 'mc-modo',
      title: 'Alternar entre escuta automática (mãos livres) e toque para falar',
    }, () => {
      this.maosLivres = !this.maosLivres;
      avisar(this.maosLivres ? 'Mãos livres ligado: abre o microfone após cada agente.' : 'Toque para falar ligado.');
      this.render();
    });

    const btVel = botao(formatarVelocidade(this.velocidade), {
      classe: 'fantasma pequeno mc-bt-vel',
      'data-acao': 'mc-velocidade',
      title: 'Trocar velocidade da voz',
      rotuloAria: `Velocidade ${formatarVelocidade(this.velocidade)}. Trocar velocidade`,
    }, () => {
      this.velocidade = proximaVelocidade(this.velocidade);
      this.render();
    });

    const btAtualizar = botao('Atualizar', {
      classe: 'fantasma pequeno',
      'data-acao': 'mc-atualizar',
      disabled: this.fase === 'carregando',
    }, () => this.carregarFila({ iniciar: false }));

    const btFechar = botao('', {
      classe: 'fantasma pequeno mc-bt-fechar',
      'data-acao': 'mc-fechar',
      rotuloAria: 'Sair da Mesa do Chefe (Esc)',
      title: 'Sair da Mesa do Chefe (Esc)',
    }, () => this.fechar());
    btFechar.append(iconeFechar(17), h('span', 'Sair'));

    const cab = h('header.mc-cab',
      h('div.mc-cab-esq',
        h('span.mc-marca-ico', { 'aria-hidden': 'true' }, iconeMesa(20)),
        h('div.mc-cab-tits',
          h('h1.mc-tit', { id: 'mc-titulo' }, 'Mesa do Chefe'),
          h('span.mc-status', { 'data-fase': this.fase, role: 'status', 'aria-live': 'polite' }, this.rotuloFase()),
        ),
      ),
      h('div.mc-cab-acoes', bt3d, btModo, btVel, btAtualizar, btFechar),
    );

    const alerta = this.mensagemErro
      ? h('div.alerta.mc-alerta', { role: 'alert' }, this.mensagemErro)
      : null;

    // Escritório 3D interativo (reutiliza o mesmo <canvas> entre renders)
    const palco3dEl = this.garantirPalco3d();

    // Palco do item atual
    const palcoItem = this.renderPalcoItem(atual);

    // Painel de confirmação (3 s) ou dock de voz
    const dock = this.confirmacao
      ? this.renderConfirmacao()
      : this.renderDockVoz(atual);

    // Coluna lateral: fila e histórico
    const lateral = this.renderLateral(atual);

    const corpo = h('div.mc-corpo',
      h('section.mc-principal', { 'aria-label': 'Agente atual e controle de voz' },
        alerta,
        palco3dEl,
        palcoItem,
        dock,
      ),
      lateral,
    );

    limpar(this.elRaiz, h('div.mc-janela', cab, corpo));
  }

  renderPalcoItem(atual) {
    if (this.fase === 'carregando' && !atual) {
      return h('article.cartao.mc-cartao.mc-carregando', { 'aria-busy': 'true' },
        h('h2', 'Buscando dúvidas e trabalhos concluídos…'),
        h('p.texto-2', 'Os agentes entram em fila assim que a lista carregar.'),
      );
    }

    if (!atual) {
      const avisosExtras = [];
      if (this.contagens.subir > 0) {
        avisosExtras.push(botao(`Abrir Subir (${this.contagens.subir})`, {
          classe: 'pequeno',
          'data-acao': 'mc-ir-subir',
        }, () => {
          this.fechar();
          emitir('navegar', { vista: 'subir' });
        }));
      }
      if (this.contagens.envios > 0) {
        avisosExtras.push(botao(`Ver Envios (${this.contagens.envios})`, {
          classe: 'pequeno',
          'data-acao': 'mc-ir-envios',
        }, () => {
          this.fechar();
          emitir('navegar', { vista: 'porti', subvista: 'envios' });
        }));
      }
      return h('article.cartao.mc-cartao.mc-vazio', { 'data-mc-vazio': '1' },
        h('h2', 'Mesa livre agora'),
        h('p.texto-2', 'Nenhuma dúvida aberta nem trabalho concluído pendente. Tudo o que você falar vai direto para a Caixa.'),
        avisosExtras.length ? h('div.mc-extras-vazio', avisosExtras) : null,
      );
    }

    const seloCls = atual.tipo === 'duvida'
      ? 'selo vez'
      : atual.tipo === 'concluido'
        ? 'selo ok'
        : atual.somenteClique
          ? 'selo mc-selo-clique'
          : 'selo vez';
    const seloTxt = atual.tipo === 'duvida'
      ? 'Dúvida'
      : atual.tipo === 'concluido'
        ? 'Concluído'
        : atual.tipo === 'aviso_subir'
          ? 'Subir (clique)'
          : atual.tipo === 'aviso_envio'
            ? 'Envio (clique)'
            : 'Esperando resposta';

    const titEl = h('h2.mc-item-tit');
    revelarEm(titEl, atual.titulo);

    const corpoEl = h('div.mc-item-corpo');
    revelarEm(corpoEl, atual.corpo || atual.titulo);
    vincularArquivosNaDuvida(corpoEl, { areaAtiva: atual.area_trabalho || atual.area || estado.areaAtiva });

    const ctxEl = atual.contexto
      ? (() => {
        const el = h('div.mc-item-ctx');
        revelarEm(el, atual.contexto.slice(0, 1200));
        return el;
      })()
      : null;

    const opcoesEl = atual.tipo === 'duvida' && atual.opcoes.length
      ? h('div.mc-opcoes', { role: 'group', 'aria-label': 'Opções da dúvida' },
        atual.opcoes.map((op) => {
          const bt = h('button.botao.pequeno.mc-opcao-bt', {
            type: 'button',
            'data-acao': 'mc-opcao',
            'data-opcao-indice': String(op.indice),
          },
            h('span.mc-opcao-num.mono', String(op.indice)),
            (() => {
              const sp = h('span.mc-opcao-txt');
              revelarEm(sp, op.rotulo);
              return sp;
            })(),
          );
          bt.addEventListener('click', () => {
            this.abrirConfirmacao({
              acao: 'responder_duvida_opcao',
              texto: op.rotulo,
              opcaoId: op.id,
              opcaoRotulo: op.rotulo,
              rotuloDestino: `Responder dúvida de ${atual.nome} · opção ${op.indice}`,
            }, atual);
          });
          return bt;
        }),
      )
      : null;

    const btAbrirChat = atual.sessao
      ? botao('Abrir chat', {
        classe: 'fantasma pequeno',
        'data-acao': 'mc-abrir-chat',
      }, () => {
        const sid = atual.sessao;
        this.fechar();
        emitir('abrir-sessao', { sessao: sid });
      })
      : null;

    const btAbrirAbaCritica = atual.somenteClique
      ? botao(atual.tipo === 'aviso_subir' ? 'Abrir aba Subir' : 'Abrir Envios', {
        classe: 'primario pequeno',
        'data-acao': 'mc-abrir-critico',
      }, () => {
        const destino = atual.tipo === 'aviso_subir' ? { vista: 'subir' } : { vista: 'porti', subvista: 'envios' };
        this.fechar();
        emitir('navegar', destino);
      })
      : null;

    const metaPartes = [
      atual.slug && atual.nome.toLowerCase() !== atual.slug.toLowerCase() ? `@${atual.slug}` : '',
      atual.cargo,
      atual.area,
      atual.criadoEm ? tempoRelativo(new Date(atual.criadoEm).toISOString()) : '',
    ].filter(Boolean);

    return h('article.cartao.mc-cartao', { 'data-item-tipo': atual.tipo, 'data-item-chave': atual.chave },
      h('div.mc-item-cab',
        criarAvatar(atual.slug, this.fase === 'falando' ? 'rodando' : 'parada', 'm', undefined, { animar: this.fase === 'falando' }),
        h('div.mc-item-id',
          h('div.mc-item-nome-linha',
            h('strong.mc-item-nome', atual.nome),
            h('span', { classe: seloCls }, seloTxt),
          ),
          metaPartes.length ? h('div.mc-item-meta', metaPartes.join(' · ')) : null,
        ),
        h('div.mc-item-cab-acoes', btAbrirAbaCritica, btAbrirChat),
      ),
      titEl,
      corpoEl,
      ctxEl,
      opcoesEl,
    );
  }

  renderConfirmacao() {
    const conf = this.confirmacao;
    const ehCaixa = conf.interpretacao.acao === 'caixa';
    const bloqueado = conf.interpretacao.acao === 'bloqueado_clique';

    const prog = !bloqueado && !conf.editando && conf.totalMs > 0
      ? h('progress.mc-prog', { max: String(conf.totalMs), value: String(conf.restanteMs), 'aria-label': 'Contagem para envio automático' })
      : null;
    this.elProgConfirmar = prog;

    const tempoEl = !bloqueado && !conf.editando && conf.totalMs > 0
      ? h('span.mc-conf-tempo.mono', `${Math.ceil(conf.restanteMs / 1000)} s`)
      : null;
    this.elTempoConfirmar = tempoEl;

    const corpoTexto = conf.editando
      ? (() => {
        const ta = h('textarea.campo.mc-conf-campo', {
          rows: '3',
          'aria-label': 'Editar transcrição antes de enviar',
        });
        ta.value = conf.texto;
        ta.addEventListener('input', () => { conf.texto = ta.value; });
        return ta;
      })()
      : h('p.mc-conf-texto', conf.texto);

    const bts = [];
    if (!bloqueado) {
      bts.push(botao('Enviar agora', {
        classe: 'primario',
        'data-acao': 'mc-confirmar-agora',
      }, () => this.confirmarAgora()));
    }
    if (!ehCaixa) {
      bts.push(botao('Mandar pra Caixa', {
        classe: bloqueado ? 'primario' : 'pequeno',
        'data-acao': 'mc-trocar-caixa',
      }, () => this.trocarDestinoParaCaixa()));
    }
    if (!conf.editando && !bloqueado) {
      bts.push(botao('Editar', {
        classe: 'fantasma pequeno',
        'data-acao': 'mc-editar-conf',
      }, () => this.pausarContagemConfirmacao()));
    }
    bts.push(botao('Cancelar', {
      classe: 'fantasma pequeno',
      'data-acao': 'mc-cancelar-conf',
    }, () => this.cancelarConfirmacao()));

    return h('section.cartao.mc-dock.mc-confirmacao', {
      'aria-label': 'Confirmação de envio por voz',
      'data-mc-confirmacao': conf.interpretacao.acao,
    },
      h('div.mc-conf-cab',
        h('strong.mc-conf-dest', conf.interpretacao.rotuloDestino),
        tempoEl,
      ),
      prog,
      corpoTexto,
      h('div.mc-conf-acoes', bts),
    );
  }

  renderDockVoz(atual) {
    const falando = this.fase === 'falando';
    const escutando = this.fase === 'escutando';
    const transcrevendo = this.fase === 'transcrevendo';
    const enviando = this.fase === 'enviando';

    // Botão principal central do dock
    let btPrincipal;
    if (escutando) {
      btPrincipal = h('button.botao.primario.mc-bt-mic.mc-ouvindo', {
        type: 'button',
        'data-acao': 'mc-parar-escuta',
        'aria-pressed': 'true',
      }, iconeMic(20), h('span', 'Enviar fala agora'));
      btPrincipal.addEventListener('click', () => this.encerrarEscutaETranscrever());
    } else if (falando) {
      btPrincipal = h('button.botao.primario.mc-bt-mic', {
        type: 'button',
        'data-acao': 'mc-interromper-falar',
      }, iconeMic(20), h('span', 'Interromper e falar'));
      btPrincipal.addEventListener('click', () => this.interromperEFalar());
    } else if (this.fase === 'ocioso' && atual) {
      btPrincipal = h('button.botao.primario.mc-bt-mic', {
        type: 'button',
        'data-acao': 'mc-iniciar',
      }, iconeTocar(18), h('span', 'Iniciar briefing'));
      btPrincipal.addEventListener('click', () => this.iniciarBriefing());
    } else {
      const rot = atual ? 'Falar resposta' : 'Falar para a Caixa';
      btPrincipal = h('button.botao.primario.mc-bt-mic', {
        type: 'button',
        'data-acao': 'mc-falar',
        disabled: transcrevendo || enviando,
      }, iconeMic(20), h('span', transcrevendo ? 'Transcrevendo…' : enviando ? 'Enviando…' : rot));
      btPrincipal.addEventListener('click', () => this.iniciarEscuta());
    }

    const canvas = escutando
      ? h('canvas.mc-medidor', { width: '160', height: '32', 'aria-hidden': 'true' })
      : null;
    this.canvasMic = canvas;

    const acoesSec = [];
    if (escutando) {
      acoesSec.push(botao('Cancelar gravação', {
        classe: 'fantasma pequeno',
        'data-acao': 'mc-cancelar-grav',
      }, () => {
        this.pararGravacaoInterna({ descartar: true });
        this.fase = 'aguardando';
        this.render();
      }));
    } else {
      if (falando) {
        const btPausa = h('button.botao.pequeno', { type: 'button', 'data-acao': 'mc-pausar' }, iconePausar(16), h('span', 'Pausar'));
        btPausa.addEventListener('click', () => this.pausar());
        acoesSec.push(btPausa);
      } else if (atual && this.fase !== 'ocioso') {
        const btRep = h('button.botao.pequeno', { type: 'button', 'data-acao': 'mc-repetir' }, iconeRepetir(16), h('span', 'Ouvir de novo'));
        btRep.addEventListener('click', () => this.iniciarBriefing());
        acoesSec.push(btRep);
      }
      if (atual && atual.tipo === 'concluido') {
        acoesSec.push(botao('Conferido', {
          classe: 'pequeno',
          'data-acao': 'mc-conferir-direto',
        }, () => this.abrirConfirmacao({
          acao: 'conferir',
          texto: 'Conferido',
          rotuloDestino: `Marcar concluído de ${atual.nome} como conferido`,
        }, atual)));
      }
      if (atual && this.itens.length > 1) {
        const btPul = h('button.botao.fantasma.pequeno', { type: 'button', 'data-acao': 'mc-pular' }, iconePular(16), h('span', 'Próximo'));
        btPul.addEventListener('click', () => this.pularAtual({ falarProximo: true }));
        acoesSec.push(btPul);
      }
    }

    // Entrada rápida por texto (fallback se estiver sem microfone ou preferir digitar)
    const campo = h('input.campo.mc-texto-rapido', {
      type: 'text',
      placeholder: atual ? 'Ou digite resposta (comece com "caixa:" para novo pedido)…' : 'Ou digite um pedido para a Caixa…',
      'aria-label': atual ? 'Digitar resposta ou comando para a Mesa do Chefe' : 'Digitar pedido para a Caixa',
      disabled: transcrevendo || enviando,
    });
    const btEnviarTxt = botao('Enviar', {
      classe: 'pequeno',
      'data-acao': 'mc-enviar-texto',
      disabled: transcrevendo || enviando,
    }, () => {
      const t = campo.value.trim();
      if (!t) return;
      campo.value = '';
      this.processarTextoRecebido(t);
    });
    const btPraCaixa = atual
      ? h('button.botao.fantasma.pequeno', {
        type: 'button',
        'data-acao': 'mc-enviar-caixa',
        title: 'Enviar o texto direto para a Caixa',
      }, iconeCaixa(15), h('span', 'Caixa'))
      : null;
    if (btPraCaixa) {
      btPraCaixa.addEventListener('click', () => {
        const t = campo.value.trim();
        if (!t) return;
        campo.value = '';
        this.processarTextoRecebido(t, { forcarDestino: 'caixa' });
      });
    }
    campo.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        const t = campo.value.trim();
        if (!t) return;
        campo.value = '';
        this.processarTextoRecebido(t);
      }
    });

    const dica = escutando
      ? (this.maosLivres
        ? 'Fale normalmente. Ao ficar 2 s em silêncio, transcreve e mostra 3 s antes de enviar.'
        : 'Gravando. Toque em "Enviar fala agora" ou aperte Espaço ao terminar.')
      : 'Comandos de voz: "conferido", "próximo", "repetir", "pausar" ou "caixa: seu pedido".';

    return h('section.cartao.mc-dock', { 'aria-label': 'Controles de voz' },
      h('div.mc-dock-topo', btPrincipal, canvas, h('div.mc-dock-sec', acoesSec)),
      h('p.mc-dica', dica),
      h('div.mc-texto-linha', campo, btEnviarTxt, btPraCaixa),
    );
  }

  renderLateral(atual) {
    const itensFila = this.itens.length
      ? h('ul.mc-fila', this.itens.map((it) => {
        const ativo = atual && atual.chave === it.chave;
        const bt = h('button.mc-fila-item', {
          type: 'button',
          'aria-current': ativo ? 'true' : 'false',
          'data-fila-chave': it.chave,
        },
          h('span.mc-fila-topo',
            h('strong.mc-fila-nome', it.nome),
            h('span', { classe: it.tipo === 'duvida' ? 'selo vez' : it.tipo === 'concluido' ? 'selo ok' : 'selo' },
              it.tipo === 'duvida' ? 'Dúvida' : it.tipo === 'concluido' ? 'Concluído' : 'Aviso'),
          ),
          (() => {
            const sp = h('span.mc-fila-tit');
            revelarEm(sp, it.titulo);
            return sp;
          })(),
        );
        bt.addEventListener('click', () => this.selecionarItem(it.chave, { falar: true }));
        return h('li', bt);
      }))
      : h('p.texto-2.mc-fila-vazia', 'Nenhum agente esperando na fila.');

    const histEl = this.historico.length
      ? h('ul.mc-hist', this.historico.slice(0, 8).map((reg) => h('li.mc-hist-item',
        h('strong.mc-hist-rot', reg.rotulo),
        reg.texto ? h('span.mc-hist-txt', reg.texto) : null,
      )))
      : h('p.texto-2.mc-fila-vazia', 'Suas respostas e pedidos enviados aparecem aqui.');

    return h('aside.mc-lateral', { 'aria-label': 'Fila de agentes e histórico' },
      h('section.cartao.mc-lat-sec',
        h('div.mc-lat-cab',
          h('h2', 'Na fila'),
          h('span.contador-aba', String(this.itens.length)),
        ),
        itensFila,
      ),
      h('section.cartao.mc-lat-sec',
        h('div.mc-lat-cab',
          h('h2', 'Despachados'),
          h('span.contador-aba', String(this.historico.length)),
        ),
        histEl,
      ),
    );
  }
}

export function abrirMesaChefe(opcoes = {}) {
  if (!logado() || ehSoApps()) return null;
  if (!instanciaAtiva) {
    instanciaAtiva = new ControladorMesaChefe({
      ...opcoes,
      aoFechar: () => {
        instanciaAtiva = null;
        if (opcoes.aoFechar) opcoes.aoFechar();
      },
    });
  }
  instanciaAtiva.abrir(opcoes.origem || null);
  return instanciaAtiva;
}

export function fecharMesaChefe() {
  if (instanciaAtiva) instanciaAtiva.fechar();
}

export function mesaChefeAtiva() {
  return instanciaAtiva;
}

/** Injeta botão da Mesa do Chefe na barra lateral e no cabeçalho mobile (0 B na Faixa 1). */
export function ligarMesaChefe(doc = typeof document !== 'undefined' ? document : null) {
  if (!doc || typeof doc.getElementById !== 'function') return false;
  if (ehSoApps()) return false;

  // 1) Item na barra lateral (Orquestração, logo após Por ti)
  const navOrq = doc.querySelector('nav.rail-orq');
  const abaPorti = doc.getElementById('aba-porti');
  if (navOrq && !doc.getElementById('aba-mesa-chefe')) {
    const cont = h('span.contador-aba', { id: 'contador-mesa-chefe', hidden: true }, '0');
    const bt = h('button.rail-item', {
      id: 'aba-mesa-chefe',
      type: 'button',
      'data-acao': 'abrir-mesa-chefe',
      title: 'Modo Mesa do Chefe por voz (Alt+M)',
    },
      iconeMesa(18),
      h('span.rail-txt', 'Mesa do Chefe'),
      cont,
    );
    bt.addEventListener('click', () => {
      // Fecha gaveta mobile se aberta
      const btRec = doc.getElementById('bt-rail-recolher');
      const casca = doc.getElementById('casca');
      if (casca && casca.getAttribute('data-gaveta') === 'aberta' && btRec) btRec.click();
      abrirMesaChefe({ origem: bt });
    });
    if (abaPorti && abaPorti.parentNode === navOrq && typeof abaPorti.after === 'function') {
      abaPorti.after(bt);
    } else {
      navOrq.append(bt);
    }
  }

  // 2) Atalho compacto no topo mobile (44×44, só ícone + badge) antes do botão Abas
  const mobTopo = doc.querySelector('header.mob-topo');
  const mobAbas = doc.getElementById('bt-mob-abas');
  if (mobTopo && !doc.getElementById('bt-mob-mesa-chefe')) {
    const badgeMob = h('span.contador-vez.mob-badge', { id: 'mob-cont-mesa-chefe', hidden: true }, '0');
    const btMob = h('button.botao.fantasma.pequeno.icone.mc-mob-bt', {
      id: 'bt-mob-mesa-chefe',
      type: 'button',
      'data-acao': 'abrir-mesa-chefe-mob',
      'aria-label': 'Abrir Mesa do Chefe por voz',
      title: 'Mesa do Chefe',
    }, iconeMesa(18), badgeMob);
    btMob.addEventListener('click', () => abrirMesaChefe({ origem: btMob }));
    if (mobAbas && mobAbas.parentNode === mobTopo && typeof mobAbas.before === 'function') {
      mobAbas.before(btMob);
    } else {
      mobTopo.append(btMob);
    }
  }

  if (!cascaLigada) {
    cascaLigada = true;
    ouvir('orq-estado', () => atualizarBadgesMesa(doc));
    ouvir('n3a-porti', () => atualizarBadgesMesa(doc));
    ouvir('contador', () => atualizarBadgesMesa(doc));
    ouvir('estado-limpo', () => {
      fecharMesaChefe();
      atualizarBadgesMesa(doc);
    });
    if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
      window.addEventListener('keydown', (e) => {
        if (e.altKey && !e.ctrlKey && !e.metaKey && e.key && e.key.toLowerCase() === 'm') {
          if (!logado() || ehSoApps()) return;
          e.preventDefault();
          if (instanciaAtiva) fecharMesaChefe();
          else abrirMesaChefe();
        }
      });
      window.addEventListener('pagehide', () => fecharMesaChefe());
    }
  }

  atualizarBadgesMesa(doc);
  return true;
}
