// N3-A · ditado resiliente no compositor (W-84 + EM-N3b/W-128, CM-33).
// Grava no aparelho (MediaRecorder: audio/mp4 no iOS, webm/ogg/wav nos outros), guarda os blocos
// em IndexedDB enquanto grava (sobrevive a recarregar a página), e manda o áudio só para o próprio
// servidor do Orquestrador (POST /api/v1/ditado/transcrever). Nenhum serviço de fora é chamado daqui:
// nada de reconhecimento de fala do navegador (que manda o áudio para terceiros).
// Limites: 10 min, 15 MiB, descarta < 0,5 s, uma gravação ativa por vez.
// Parar: o texto entra no cursor para revisão e nunca sai sozinho. Mandar com a gravação ativa (ou
// ainda transcrevendo): encerra, espera o texto, insere e o envio segue na hora (`pararEInserir`).
// CSP C-8: medidor em <canvas> 2D; zero estilo inline.

import { h, botao, limpar } from '../dom.js';
import { cabecalhosAuth, novaChave, ErroApi, mensagemAmigavel } from '../api.js';
import { estado, ouvir } from '../estado.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { inserirNoCursor } from './n3a-compositor.js';

export const DURACAO_MAX_MS = 10 * 60 * 1000;
export const TAMANHO_MAX = 15 * 1024 * 1024;
export const DURACAO_MIN_MS = 500;
export const TENTATIVAS = 4;
export const BANCO = 'nucleo-n3a';
const LOJA = 'ditado';
export const ESTADOS = ['gravando', 'transcrevendo', 'sem_fala_detectada', 'falhou', 'pronto'];
const MIMES = ['audio/mp4', 'audio/webm;codecs=opus', 'audio/webm', 'audio/ogg;codecs=opus', 'audio/ogg', 'audio/wav'];

let ativa = null; // a única gravação em curso na página

/** Primeiro formato que o aparelho grava (iOS só grava audio/mp4). */
export function escolherMime(suporta = (m) => typeof MediaRecorder !== 'undefined' && MediaRecorder.isTypeSupported && MediaRecorder.isTypeSupported(m)) {
  return MIMES.find((m) => {
    try {
      return suporta(m);
    } catch {
      return false;
    }
  }) || '';
}

export function extensao(mime) {
  return /mp4|aac|m4a/.test(mime) ? 'm4a' : /ogg/.test(mime) ? 'ogg' : /wav/.test(mime) ? 'wav' : 'webm';
}

// ---------------------------------------------------------------------------
// IndexedDB: blocos da gravação em curso (apagados ao inserir, descartar, sair ou 401)
// ---------------------------------------------------------------------------
function abrirBanco() {
  return new Promise((ok, falha) => {
    if (typeof indexedDB === 'undefined') return falha(new Error('sem IndexedDB'));
    const r = indexedDB.open(BANCO, 3);
    r.onupgradeneeded = () => {
      const db = r.result;
      if (!db.objectStoreNames.contains(LOJA)) db.createObjectStore(LOJA, { keyPath: ['gravacao', 'seq'] });
      if (!db.objectStoreNames.contains('compartilhado')) db.createObjectStore('compartilhado', { keyPath: 'id' });
      if (!db.objectStoreNames.contains('push')) db.createObjectStore('push', { keyPath: 'id' });
    };
    r.onsuccess = () => ok(r.result);
    r.onerror = () => falha(r.error);
  });
}

async function comLoja(modo, fn) {
  const db = await abrirBanco();
  try {
    return await new Promise((ok, falha) => {
      const tx = db.transaction(LOJA, modo);
      const res = fn(tx.objectStore(LOJA));
      tx.oncomplete = () => ok(res && 'result' in res ? res.result : undefined);
      tx.onerror = () => falha(tx.error);
      tx.onabort = () => falha(tx.error);
    });
  } finally {
    db.close();
  }
}

export const idb = {
  guardar: (gravacao, seq, blob, mime, dono) => comLoja('readwrite', (s) => s.put({ gravacao, seq, blob, mime, dono, em: Date.now() })).catch(() => {}),
  todos: () => comLoja('readonly', (s) => s.getAll()).catch(() => []),
  apagar: (gravacao) => comLoja('readwrite', (s) => s.delete(IDBKeyRange.bound([gravacao, 0], [gravacao, Number.MAX_SAFE_INTEGER]))).catch(() => {}),
  limpar: () => comLoja('readwrite', (s) => s.clear()).catch(() => {}),
};

// W-95: sair / 401 apaga o que ficou gravado no aparelho
ouvir('estado-limpo', () => {
  if (ativa) ativa.descartar(true);
  idb.limpar();
});

// ---------------------------------------------------------------------------
// Transcrição (só no servidor do Orquestrador)
// ---------------------------------------------------------------------------
export async function transcrever(blob, mime, { idioma = 'pt-BR', chave = novaChave(), sinal, espera = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  let ultimo = null;
  for (let t = 0; t < TENTATIVAS; t++) {
    if (t) await espera(1000 * 2 ** (t - 1)); // 1 s, 2 s, 4 s
    const fd = new FormData();
    fd.append('audio', blob, `ditado.${extensao(mime)}`);
    fd.append('idioma', idioma);
    if (estado.areaAtiva) fd.append('area', estado.areaAtiva);
    let resp;
    try {
      resp = await fetch('/api/v1/ditado/transcrever', { method: 'POST', headers: cabecalhosAuth({ 'Idempotency-Key': chave, 'X-Nucleo-Acao': '1', Accept: 'application/json' }), body: fd, credentials: 'same-origin', cache: 'no-store', signal: sinal });
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      ultimo = new ErroApi(0, null, true);
      continue; // rede: tenta de novo com a mesma chave
    }
    let dados = null;
    try {
      dados = await resp.json();
    } catch {
      dados = null;
    }
    if (resp.ok && dados && dados.ok !== false) return { texto: String(dados.texto || ''), duracao_ms: dados.duracao_ms, motor: dados.motor_usado };
    ultimo = new ErroApi(resp.status, dados && dados.erro);
    if (!(resp.status >= 500 || resp.status === 429)) break;
  }
  throw ultimo || new ErroApi(0, null, true);
}

// ---------------------------------------------------------------------------
// Controle de ditado de um compositor
// ---------------------------------------------------------------------------
/**
 * @param {{ campo: HTMLTextAreaElement, botao: HTMLButtonElement, painel: HTMLElement, aoInserir?: Function, dicaEnvio?: string }} o
 * `dicaEnvio`: frase curta que o painel mostra enquanto grava, no campo cujo botão de envio manda o áudio direto.
 */
export function criarDitado(o) {
  const ctl = {
    estado: null,
    gravacao: null,
    blocos: [],
    bytes: 0,
    mime: '',
    arquivoAvulso: null,
    inicio: 0,
    rec: null,
    fluxo: null,
    analisador: null,
    audioCtx: null,
    timer: null,
    cursor: null,
    resultado: null,
    esperando: null,
    emCurso: null, // promessa do texto da transcrição em curso (gravação parando, arquivo ou nova tentativa)
    mandar: false, // um envio já espera este áudio para sair
  };
  const canvas = h('canvas.n3a-medidor', { width: '96', height: '24', 'aria-hidden': 'true' });
  const rotulo = h('span.n3a-ditado-rot');
  const tempo = h('span.mono.n3a-ditado-tempo', { 'aria-live': 'off' });
  const acoes = h('div.acoes');

  ctl.ativo = () => ctl.estado === 'gravando';
  /** Há áudio a caminho do campo: gravando, parando ou transcrevendo. */
  ctl.pendente = () => ctl.estado === 'gravando' || Boolean(ctl.emCurso);

  function pintar(est, extra) {
    ctl.estado = est;
    o.painel.hidden = !est;
    o.painel.setAttribute('data-ditado', est || '');
    o.botao.setAttribute('aria-pressed', est === 'gravando' ? 'true' : 'false');
    o.botao.setAttribute('aria-label', est === 'gravando' ? 'Parar gravação' : 'Falar (Ctrl+Shift+M)');
    if (!est) return limpar(o.painel);
    const txts = {
      gravando: `Gravando áudio… fale normalmente.${o.dicaEnvio ? ` ${o.dicaEnvio}` : ''}`,
      transcrevendo: ctl.mandar ? 'Transcrevendo para mandar…' : 'Transcrevendo áudio…',
      sem_fala_detectada: 'Não ouvi fala nesse áudio.',
      falhou: `Não deu para transcrever${extra ? `: ${extra}` : ''}.`,
      pronto: 'Texto pronto para revisar.',
    };
    rotulo.textContent = txts[est];
    const bts = [];
    if (est === 'gravando') bts.push(botao('Parar', { classe: 'pequeno', 'data-acao': 'ditado-parar' }, () => parar()));
    if (est === 'falhou') bts.push(botao('Tentar novamente', { classe: 'primario pequeno', 'data-acao': 'ditado-repetir' }, () => acompanhar(enviarParaTranscrever())));
    if (est === 'pronto' && ctl.resultado !== null) bts.push(botao('Inserir no campo', { classe: 'primario pequeno', 'data-acao': 'ditado-inserir' }, () => inserir()));
    if (typeof o.aoArquivo === 'function' && est !== 'transcrevendo') bts.push(botao('Enviar arquivo', { classe: 'fantasma pequeno', 'data-acao': 'ditado-arquivo' }, () => o.aoArquivo()));
    if (est !== 'transcrevendo') bts.push(botao('Descartar', { classe: 'fantasma pequeno', 'data-acao': 'ditado-descartar' }, () => ctl.descartar()));
    limpar(acoes, bts);
    const previa = est === 'pronto' && ctl.resultado ? h('p.n3a-ditado-previa') : null;
    if (previa) revelarEm(previa, ctl.resultado);
    limpar(o.painel, est === 'gravando' ? canvas : null, rotulo, est === 'gravando' ? tempo : null, previa, acoes);
  }

  function relogio() {
    const passou = Date.now() - ctl.inicio;
    const resta = Math.max(0, DURACAO_MAX_MS - passou);
    const mm = Math.floor(resta / 60000);
    const ss = Math.floor((resta % 60000) / 1000);
    tempo.textContent = `${mm}:${String(ss).padStart(2, '0')} restantes`;
    tempo.setAttribute('aria-label', `${mm} minutos e ${ss} segundos restantes`);
    if (resta <= 0) parar();
    desenharMedidor();
  }

  function desenharMedidor() {
    const ctx = canvas.getContext && canvas.getContext('2d');
    if (!ctx || !ctl.analisador) return;
    const dados = new Uint8Array(ctl.analisador.frequencyBinCount);
    ctl.analisador.getByteFrequencyData(dados);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    const cor = typeof getComputedStyle === 'function' ? getComputedStyle(canvas).color : '#6d4bd8';
    ctx.fillStyle = cor || '#6d4bd8';
    const n = 12;
    const passo = Math.floor(dados.length / n) || 1;
    for (let i = 0; i < n; i++) {
      const v = dados[i * passo] / 255;
      const alt = Math.max(2, Math.round(v * canvas.height));
      ctx.fillRect(i * 8, canvas.height - alt, 5, alt);
    }
  }

  async function iniciar() {
    if (ativa && ativa !== ctl) {
      avisar('Já tem um ditado em andamento em outro campo.', true);
      return;
    }
    const nat = typeof window !== 'undefined' && window.orquestradorNativo && window.orquestradorNativo.audio;
    if (nat && typeof nat.permitido === 'function') {
      try {
        if ((await nat.permitido()) === false) return avisar('O aparelho não liberou o microfone.', true);
      } catch {
        // sem resposta da ponte: segue pelo navegador
      }
    }
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function' || typeof MediaRecorder === 'undefined') {
      return avisar('Este navegador não grava áudio aqui.', true);
    }
    ctl.mime = escolherMime();
    try {
      ctl.fluxo = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } });
    } catch (e) {
      return avisar(e && e.name === 'NotAllowedError' ? 'Microfone bloqueado: libere o acesso para ditar.' : 'Não deu para abrir o microfone.', true);
    }
    ativa = ctl;
    ctl.gravacao = `g-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    ctl.blocos = [];
    ctl.bytes = 0;
    ctl.resultado = null;
    ctl.cursor = [o.campo.selectionStart, o.campo.selectionEnd, o.campo.value];
    try {
      ctl.rec = ctl.mime ? new MediaRecorder(ctl.fluxo, { mimeType: ctl.mime }) : new MediaRecorder(ctl.fluxo);
    } catch {
      ctl.rec = new MediaRecorder(ctl.fluxo);
    }
    ctl.mime = ctl.rec.mimeType || ctl.mime || 'audio/webm';
    let seq = 0;
    const dono = (estado.eu && estado.eu.pessoa) || '';
    ctl.rec.ondataavailable = (ev) => {
      if (!ev.data || !ev.data.size) return;
      ctl.blocos.push(ev.data);
      ctl.bytes += ev.data.size;
      idb.guardar(ctl.gravacao, seq++, ev.data, ctl.mime, dono);
      if (ctl.bytes >= TAMANHO_MAX) parar('tamanho');
    };
    ctl.rec.onstop = () => {
      if (ctl.esperando) ctl.esperando();
    };
    try {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (AC) {
        ctl.audioCtx = new AC();
        const fonte = ctl.audioCtx.createMediaStreamSource(ctl.fluxo);
        ctl.analisador = ctl.audioCtx.createAnalyser();
        ctl.analisador.fftSize = 64;
        fonte.connect(ctl.analisador);
      }
    } catch {
      ctl.analisador = null;
    }
    ctl.inicio = Date.now();
    ctl.rec.start(1000); // um bloco por segundo vai para o IndexedDB
    ctl.timer = setInterval(relogio, 250);
    pintar('gravando');
    relogio();
  }

  function soltarMicrofone() {
    clearInterval(ctl.timer);
    ctl.timer = null;
    if (ctl.fluxo) for (const t of ctl.fluxo.getTracks()) t.stop();
    ctl.fluxo = null;
    if (ctl.audioCtx && typeof ctl.audioCtx.close === 'function') ctl.audioCtx.close().catch(() => {});
    ctl.audioCtx = null;
    ctl.analisador = null;
  }

  /** Para de gravar e espera o último bloco. */
  function pararGravacao() {
    return new Promise((ok) => {
      if (!ctl.rec || ctl.rec.state === 'inactive') return ok();
      ctl.esperando = () => {
        ctl.esperando = null;
        ok();
      };
      try {
        ctl.rec.stop();
      } catch {
        ok();
      }
    });
  }

  /** Guarda a transcrição em curso: Parar de novo, o relógio ou o Mandar esperam a mesma em vez de abrir outra. */
  function acompanhar(p) {
    const em = p.finally(() => {
      if (ctl.emCurso === em) ctl.emCurso = null;
    });
    ctl.emCurso = em;
    return em;
  }

  /** Encerra a gravação e transcreve; devolve o texto inserido (null = sem texto). */
  function parar(motivo) {
    if (ctl.emCurso) return ctl.emCurso;
    if (ctl.estado !== 'gravando') return Promise.resolve(null);
    return acompanhar(encerrar(motivo));
  }

  async function encerrar(motivo) {
    const dur = Date.now() - ctl.inicio;
    await pararGravacao();
    if (ctl.estado !== 'gravando') return null; // descartada enquanto o último bloco chegava
    soltarMicrofone();
    if (ativa === ctl) ativa = null;
    if (motivo === 'tamanho') avisar('A gravação chegou a 15 MiB e parou.');
    if (dur < DURACAO_MIN_MS) {
      avisar('Gravação curta demais (menos de meio segundo): descartada.');
      await ctl.descartar();
      return null;
    }
    return enviarParaTranscrever();
  }

  async function enviarParaTranscrever() {
    const blob = ctl.arquivoAvulso || new Blob(ctl.blocos, { type: ctl.mime });
    const mimeEnvio = ctl.arquivoAvulso ? (ctl.arquivoAvulso.type || 'audio/webm') : ctl.mime;
    if (!blob.size) {
      await ctl.descartar();
      return null;
    }
    pintar('transcrevendo');
    try {
      const r = await transcrever(blob, mimeEnvio);
      // o texto sai daqui, não de ctl.resultado: inserir() zera o resultado depois de pôr no campo
      const texto = r.texto.trim();
      ctl.resultado = texto;
      ctl.arquivoAvulso = null;
      if (!texto) {
        pintar('sem_fala_detectada');
        return null;
      }
      inserir();
      return texto;
    } catch (e) {
      if (e instanceof ErroApi && e.status === 401) return null;
      pintar('falhou', mensagemAmigavel(e));
      return null;
    }
  }

  /** Transcreve um arquivo de áudio enviado pelo usuário e insere no cursor. */
  ctl.enviarArquivo = async (arquivo) => {
    if (!arquivo || !arquivo.size) return null;
    if (arquivo.size > TAMANHO_MAX) {
      avisar('O arquivo de áudio passa de 15 MiB.', true);
      return null;
    }
    if (ctl.estado === 'gravando' || ctl.estado === 'transcrevendo') {
      avisar('Já existe uma transcrição em andamento neste campo.', true);
      return null;
    }
    ctl.cursor = [o.campo.selectionStart, o.campo.selectionEnd, o.campo.value];
    ctl.arquivoAvulso = arquivo;
    ctl.mime = arquivo.type || 'audio/webm';
    ctl.resultado = null;
    return acompanhar(enviarParaTranscrever());
  };

  /** Insere no cursor (onde estava ao começar, se o campo não mudou; senão, onde está agora). */
  function inserir() {
    const t = ctl.resultado;
    if (!t) return;
    const [a, b, antes] = ctl.cursor || [];
    const mesmo = antes === o.campo.value && Number.isInteger(a);
    const ini = mesmo ? a : o.campo.selectionStart;
    const fim = mesmo ? b : o.campo.selectionEnd;
    const v = o.campo.value;
    const antesCh = v.slice(0, ini).slice(-1);
    const depoisCh = v.slice(fim, fim + 1);
    const pedaco = `${antesCh && !/\s/.test(antesCh) ? ' ' : ''}${t}${depoisCh && !/\s/.test(depoisCh) ? ' ' : ''}`;
    inserirNoCursor(o.campo, pedaco, ini, fim);
    if (o.aoInserir) o.aoInserir(t);
    const g = ctl.gravacao;
    ctl.resultado = null;
    ctl.gravacao = null;
    ctl.blocos = [];
    if (g) idb.apagar(g);
    pintar(null);
    if (typeof o.campo.focus === 'function') o.campo.focus();
  }

  ctl.descartar = async (silencioso) => {
    if (ctl.estado === 'gravando') {
      await pararGravacao();
      soltarMicrofone();
    }
    if (ativa === ctl) ativa = null;
    const g = ctl.gravacao;
    ctl.gravacao = null;
    ctl.blocos = [];
    ctl.arquivoAvulso = null;
    ctl.resultado = null;
    if (g) await idb.apagar(g);
    if (!silencioso || ctl.estado) pintar(null);
  };

  ctl.alternar = () => (ctl.estado === 'gravando' ? parar() : ctl.estado === 'transcrevendo' ? null : iniciar());

  /**
   * Mandar com áudio a caminho (gravando ou ainda transcrevendo): encerra, espera o texto, insere e devolve,
   * para o envio seguir sem outro clique. '' = não havia áudio; null = sem texto, ou outro clique já leva
   * este áudio (o envio deste clique não sai: um áudio, um pedido).
   */
  ctl.pararEInserir = async () => {
    if (!ctl.pendente()) return '';
    if (ctl.mandar) return null;
    ctl.mandar = true;
    if (ctl.estado === 'transcrevendo') pintar('transcrevendo');
    try {
      return (await parar()) || null;
    } finally {
      ctl.mandar = false;
    }
  };

  // gravação que sobrou de um recarregamento: oferece transcrever ou descartar
  if (o.recuperar !== false) recuperar(ctl, pintar);
  return ctl;
}

/** Acopla gravação por microfone + envio de arquivo de áudio em qualquer campo (agente ou dúvida). */
export function ligarAudioNoCampo({ campo, painel, aoInserir, compacto = false, recuperar = false }) {
  let ctl = null;
  const btMic = botao(compacto ? '' : 'Voz', {
    classe: compacto ? 'fantasma icone n3a-ditar' : 'fantasma pequeno n3a-ditar',
    icone: 'microfone',
    rotuloAria: 'Falar (gravar áudio)',
    title: 'Gravar áudio pelo microfone',
    'aria-pressed': 'false',
    'data-acao': 'ditar',
  }, () => ctl.alternar());
  const inputArquivo = h('input', {
    type: 'file',
    accept: 'audio/*,.mp3,.wav,.m4a,.ogg,.webm,.flac',
    hidden: true,
    'aria-hidden': 'true',
    tabindex: '-1',
  });
  ctl = criarDitado({ campo, botao: btMic, painel, aoInserir, recuperar, aoArquivo: () => inputArquivo.click() });
  inputArquivo.addEventListener('change', () => {
    const f = inputArquivo.files && inputArquivo.files[0];
    inputArquivo.value = '';
    if (f) ctl.enviarArquivo(f);
  });
  const btArquivo = botao(compacto ? '' : 'Enviar áudio', {
    classe: compacto ? 'fantasma icone' : 'fantasma pequeno',
    icone: 'anexar',
    hidden: true,
    'aria-hidden': 'true',
    tabindex: '-1',
    rotuloAria: 'Enviar arquivo de áudio para transcrever',
    title: 'Enviar arquivo de áudio para transcrever',
    'data-acao': 'enviar-audio',
  }, () => inputArquivo.click());
  return { btMic, btArquivo, inputArquivo, ctl };
}

async function recuperar(ctl, pintar) {
  const dono = (estado.eu && estado.eu.pessoa) || '';
  const todos = await idb.todos();
  const meus = todos.filter((x) => x && (!x.dono || x.dono === dono));
  if (!meus.length || ctl.estado) return;
  const g = meus[0].gravacao;
  const blocos = meus.filter((x) => x.gravacao === g).sort((a, b) => a.seq - b.seq);
  ctl.gravacao = g;
  ctl.blocos = blocos.map((x) => x.blob);
  ctl.mime = blocos[0].mime || 'audio/webm';
  pintar('falhou', 'a página recarregou durante a gravação; o áudio ficou guardado aqui');
}
