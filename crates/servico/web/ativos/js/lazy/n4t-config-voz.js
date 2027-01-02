// Painel de Voz multi-provedor com fallback ordenado (Transcrição STT + Leitura TTS).
// Carregado sob demanda (lazy, <= 60 KiB). CSP C-8 / Trusted Types: zero estilo inline, zero HTML bruto.

import { h, botao, icone } from '../dom.js';
import { estado, podeEscrever } from '../estado.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import { urlSegura } from './formatar.js';
import {
  carregarCssN4, lista, obj, enc, ler, mudar, textoErro, interruptor, seletor, campoSegredo, cabSecao,
} from './n4t-comum.js';
import { textoLimpoParaPedido } from './pedir-ia.js';

const C = '/api/v1/config';
const URL_CONVITE_ASSEMBLYAI = ['https:', '', 'assemblyai.cello.so', 'b73f5cpgioa'].join('/');

export const PROVS_STT_VOZ = [
  ['local', 'Modelo local no servidor'],
  ['no_corppane', 'Nó do CorpPane (máquina / GPU local)'],
  ['assemblyai', 'AssemblyAI'],
  ['elevenlabs', 'ElevenLabs (Scribe)'],
  ['openai', 'OpenAI (Whisper / GPT-4o)'],
  ['groq', 'Groq (Whisper Turbo)'],
  ['deepgram', 'Deepgram (Nova)'],
  ['gemini', 'Google Gemini (Áudio)'],
];

export const PROVS_TTS_VOZ = [
  ['no_corppane', 'Nó do CorpPane (máquina / GPU local)'],
  ['elevenlabs', 'ElevenLabs'],
  ['openai', 'OpenAI (TTS)'],
  ['gemini', 'Google Gemini (TTS)'],
  ['navegador', 'Voz do navegador'],
];

const CMD_DOCKER_SPEACHES = 'docker run -d --name corppane-voz --gpus all -p 127.0.0.1:8000:8000 ghcr.io/speaches-ai/speaches:latest-cuda';

const VELS_VOZ = [['0.75', '0,75×'], ['1', '1×'], ['1.25', '1,25×'], ['1.5', '1,5×'], ['2', '2×']];
const IDIOMAS_VOZ = [['pt-BR', 'Português (Brasil)'], ['en-US', 'Inglês (EUA)'], ['es-ES', 'Espanhol']];

const iconeSeguro = (nome, reserva = 'audio') => (icone(nome).childNodes.length > 0 ? nome : reserva);

let cssVozPedido = false;
/** Injeta o CSS lazy do painel de Voz uma única vez, sem estilos inline. */
export function carregarCssVoz() {
  if (cssVozPedido || typeof document === 'undefined' || !document.head) return;
  cssVozPedido = true;
  if (document.getElementById('css-lazy-n4t-config-voz')) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-n4t-config-voz';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/n4t-config-voz.css', import.meta.url).href;
  document.head.append(link);
}

/** Rótulo de prioridade: 1º Principal, 2º Fallback, 3º Fallback... */
export function rotuloPrioridadeVoz(idx) {
  return idx === 0 ? '1º Principal' : `${idx + 1}º Fallback`;
}

/** Move um método na lista ordenada (delta = -1 para subir, +1 para descer). */
export function moverMetodo(itens, idx, delta) {
  if (!Array.isArray(itens)) return false;
  const alvo = idx + delta;
  if (idx < 0 || idx >= itens.length || alvo < 0 || alvo >= itens.length || idx === alvo) return false;
  const tmp = itens[idx];
  itens[idx] = itens[alvo];
  itens[alvo] = tmp;
  return true;
}

function proxUid(painel, prefixo) {
  const n = (painel._seqUid = (painel._seqUid || 0) + 1);
  return `${prefixo}-${n}`;
}

function normalizarMetodoStt(raw, painel) {
  const m = obj(raw);
  return {
    _uid: proxUid(painel, 'stt'),
    id: txt(m.id),
    ativo: m.ativo !== false,
    rotulo: txt(m.rotulo),
    provedor: txt(m.provedor, 'local'),
    modelo: txt(m.modelo),
    no_id: txt(m.no_id),
    chave_configurada: Boolean(m.chave_configurada),
    chave_sufixo: txt(m.chave_sufixo),
    remover_chave: false,
  };
}

function normalizarMetodoTts(raw, painel) {
  const m = obj(raw);
  return {
    _uid: proxUid(painel, 'tts'),
    id: txt(m.id),
    ativo: m.ativo !== false,
    rotulo: txt(m.rotulo),
    provedor: txt(m.provedor, 'navegador'),
    modelo: txt(m.modelo),
    voz: txt(m.voz),
    no_id: txt(m.no_id),
    velocidade: String(Number(m.velocidade) || 1),
    chave_configurada: Boolean(m.chave_configurada),
    chave_sufixo: txt(m.chave_sufixo),
    chave_herdada_stt: Boolean(m.chave_herdada_stt),
    remover_chave: false,
  };
}

/** Normaliza payload de GET /api/v1/config/voz (com `metodos` ou legado) para o rascunho editável. */
export function normalizarConfigVoz(d, painel = {}) {
  const dados = obj(d);
  const sttSrv = obj(dados.stt);
  const ttsSrv = obj(dados.tts);
  const sttBrutos = lista(sttSrv.metodos);
  const ttsBrutos = lista(ttsSrv.metodos);

  const sttMetodos = sttBrutos.length
    ? sttBrutos.map((x) => normalizarMetodoStt(x, painel))
    : [normalizarMetodoStt({
      ativo: true,
      provedor: txt(sttSrv.provedor, 'local'),
      modelo: txt(sttSrv.modelo),
      no_id: txt(sttSrv.no_id),
      chave_configurada: Boolean(sttSrv.chave_configurada),
      chave_sufixo: txt(sttSrv.chave_sufixo),
    }, painel)];

  const ttsMetodos = ttsBrutos.length
    ? ttsBrutos.map((x) => normalizarMetodoTts(x, painel))
    : [normalizarMetodoTts({
      ativo: txt(ttsSrv.modo, 'navegador') !== 'desligado',
      provedor: txt(ttsSrv.provedor, 'navegador'),
      modelo: txt(ttsSrv.modelo),
      voz: txt(ttsSrv.voz),
      no_id: txt(ttsSrv.no_id),
      velocidade: Number(ttsSrv.velocidade) || 1,
      chave_configurada: Boolean(ttsSrv.chave_configurada),
      chave_sufixo: txt(ttsSrv.chave_sufixo),
      chave_herdada_stt: Boolean(ttsSrv.chave_herdada_stt),
    }, painel)];

  return {
    stt: { metodos: sttMetodos },
    tts: { metodos: ttsMetodos },
    idioma: txt(dados.idioma, 'pt-BR'),
    pontuacao: dados.pontuacao !== false,
    vocabulario: dados.vocabulario !== false,
    atalho: txt(dados.atalho, 'Alt+D'),
    auto_ler_respostas: Boolean(dados.auto_ler_respostas),
  };
}

/** Monta o corpo de PUT /api/v1/config/voz com `metodos` e espelho legado do 1º método ativo. */
export function montarCorpoSalvarVoz(cfg, { lerChaveStt, lerChaveTts, etag } = {}) {
  const sttMetodos = lista(obj(cfg.stt).metodos).map((m, idx) => {
    const k = typeof lerChaveStt === 'function' ? txt(lerChaveStt(m)) : '';
    const noId = m.provedor === 'no_corppane' ? txt(m.no_id).trim() : '';
    return {
      id: txt(m.id || m._uid) || `stt-${idx + 1}`,
      prioridade: idx + 1,
      ativo: Boolean(m.ativo),
      ...(txt(m.rotulo).trim() ? { rotulo: txt(m.rotulo).trim() } : {}),
      provedor: txt(m.provedor, 'local'),
      modelo: txt(m.modelo).trim(),
      ...(noId ? { no_id: noId } : {}),
      ...(k ? { nova_chave: k } : {}),
      ...(m.remover_chave ? { remover_chave: true } : {}),
    };
  });
  const sttAtivo = sttMetodos.find((m) => m.ativo) || null;
  const temSttApiFallback = sttMetodos.some((m, i) => i > 0 && m.ativo && m.provedor !== 'local');
  const sttModo = !sttAtivo
    ? 'local'
    : sttAtivo.provedor === 'local'
      ? (temSttApiFallback ? 'auto' : 'local')
      : 'api';

  const ttsMetodos = lista(obj(cfg.tts).metodos).map((m, idx) => {
    const k = typeof lerChaveTts === 'function' ? txt(lerChaveTts(m)) : '';
    const noId = m.provedor === 'no_corppane' ? txt(m.no_id).trim() : '';
    return {
      id: txt(m.id || m._uid) || `tts-${idx + 1}`,
      prioridade: idx + 1,
      ativo: Boolean(m.ativo),
      ...(txt(m.rotulo).trim() ? { rotulo: txt(m.rotulo).trim() } : {}),
      provedor: txt(m.provedor, 'navegador'),
      modelo: txt(m.modelo).trim(),
      voz: txt(m.voz).trim(),
      ...(noId ? { no_id: noId } : {}),
      velocidade: Number(m.velocidade) || 1,
      ...(k ? { nova_chave: k } : {}),
      ...(m.remover_chave ? { remover_chave: true } : {}),
    };
  });
  const ttsAtivo = ttsMetodos.find((m) => m.ativo) || null;
  const ttsModo = !ttsAtivo
    ? 'desligado'
    : ttsAtivo.provedor === 'navegador'
      ? 'navegador'
      : 'api';

  return {
    stt: {
      modo: sttModo,
      provedor: sttAtivo ? sttAtivo.provedor : 'local',
      modelo: sttAtivo ? sttAtivo.modelo : '',
      ...(sttAtivo && sttAtivo.no_id ? { no_id: sttAtivo.no_id } : {}),
      ...(sttAtivo && sttAtivo.nova_chave ? { nova_chave: sttAtivo.nova_chave } : {}),
      ...(sttAtivo && sttAtivo.remover_chave ? { remover_chave: true } : {}),
      metodos: sttMetodos,
    },
    tts: {
      modo: ttsModo,
      provedor: ttsAtivo ? ttsAtivo.provedor : 'navegador',
      modelo: ttsAtivo ? ttsAtivo.modelo : '',
      voz: ttsAtivo ? ttsAtivo.voz : '',
      ...(ttsAtivo && ttsAtivo.no_id ? { no_id: ttsAtivo.no_id } : {}),
      velocidade: ttsAtivo ? ttsAtivo.velocidade : 1,
      ...(ttsAtivo && ttsAtivo.nova_chave ? { nova_chave: ttsAtivo.nova_chave } : {}),
      ...(ttsAtivo && ttsAtivo.remover_chave ? { remover_chave: true } : {}),
      metodos: ttsMetodos,
    },
    idioma: txt(cfg.idioma, 'pt-BR'),
    pontuacao: cfg.pontuacao !== false,
    vocabulario: cfg.vocabulario !== false,
    atalho: txt(cfg.atalho, 'Alt+D'),
    auto_ler_respostas: Boolean(cfg.auto_ler_respostas),
    ...(etag ? { etag_base: etag } : {}),
  };
}

function opcoesComAtual(base, atual) {
  if (!atual || base.some(([v]) => v === atual)) return base;
  return [...base, [atual, atual]];
}

function blocoConviteProvedor(provedor, meta) {
  const urlMeta = urlSegura(obj(meta).url_convite);
  if (provedor !== 'assemblyai' && !urlMeta) return null;
  const href = urlMeta || URL_CONVITE_ASSEMBLYAI;
  const texto = provedor === 'assemblyai'
    ? 'Criar conta / convite AssemblyAI'
    : `Criar conta / convite ${txt(obj(meta).nome, provedor)}`;
  return h('div.n4t-voz-convite-box',
    h('span.apoio', 'Precisa de chave?'),
    h('a.n4t-voz-convite', {
      href,
      target: '_blank',
      rel: 'noopener noreferrer',
      'data-voz-convite': provedor,
    }, texto),
  );
}

function obterSegredo(mapa, uid, rotulo, nome) {
  let seg = mapa.get(uid);
  if (!seg) {
    seg = campoSegredo(rotulo, nome);
    mapa.set(uid, seg);
  }
  return seg;
}

async function testarMicFallback(painel, canvas, bt) {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    avisar('Este navegador não dá acesso ao microfone.', true);
    return;
  }
  try {
    const fluxo = await navigator.mediaDevices.getUserMedia({ audio: true });
    const AC = globalThis.AudioContext || globalThis.webkitAudioContext;
    const ctx = new AC();
    const an = ctx.createAnalyser();
    an.fftSize = 256;
    ctx.createMediaStreamSource(fluxo).connect(an);
    const buf = new Uint8Array(an.frequencyBinCount);
    const g = canvas.getContext('2d');
    const cor = typeof getComputedStyle === 'function' ? (getComputedStyle(canvas).color || '#888') : '#888';
    const fim = Date.now() + 15000;
    painel.mic = { fluxo, ctx, raf: 0 };
    if (bt && bt.lastChild) bt.lastChild.textContent = 'Parar teste';
    const passo = () => {
      if (!painel.mic) return;
      an.getByteTimeDomainData(buf);
      let pico = 0;
      for (const v of buf) pico = Math.max(pico, Math.abs(v - 128));
      g.clearRect(0, 0, canvas.width, canvas.height);
      g.fillStyle = cor;
      g.fillRect(0, 0, Math.round((pico / 128) * canvas.width), canvas.height);
      canvas.setAttribute('aria-valuenow', String(Math.round((pico / 128) * 100)));
      if (Date.now() > fim) { pararMicFallback(painel, bt); return; }
      painel.mic.raf = requestAnimationFrame(passo);
    };
    passo();
  } catch (e) {
    avisar(e && e.name === 'NotAllowedError' ? 'Microfone bloqueado no navegador.' : 'Não deu para abrir o microfone.', true);
  }
}

function pararMicFallback(painel, bt) {
  if (!painel.mic) return;
  cancelAnimationFrame(painel.mic.raf);
  for (const t of painel.mic.fluxo.getTracks()) t.stop();
  painel.mic.ctx.close().catch(() => {});
  painel.mic = null;
  if (bt && bt.lastChild) bt.lastChild.textContent = 'Testar microfone';
}

function garantirEstadoPainel(painel) {
  if (!painel._segSttMap) painel._segSttMap = new Map();
  if (!painel._segTtsMap) painel._segTtsMap = new Map();
  if (typeof painel.aoMudar !== 'function') painel.aoMudar = () => {};
}

function formatarHardwareNo(no) {
  const partes = [];
  if (Number(no.cpus) > 0) partes.push(`${Number(no.cpus)} CPUs`);
  if (Number(no.ram_livre_gb) > 0) {
    partes.push(`${String(no.ram_livre_gb).replace('.', ',')} GB RAM livre`);
  } else if (Number(no.ram_total_gb) > 0) {
    partes.push(`${String(no.ram_total_gb).replace('.', ',')} GB RAM`);
  }
  if (txt(no.sistema)) partes.push(txt(no.sistema));
  return partes.join(' · ') || 'Máquina pareada';
}

function opcoesNosVoz(nosDisponiveis, atual) {
  const base = [['auto', 'Automático (melhor nó conectado com voz pronta)']];
  for (const n of lista(nosDisponiveis)) {
    const noId = txt(n.no_id);
    if (!noId) continue;
    const nome = txt(n.nome, txt(n.maquina, noId));
    const detalhes = [n.conectado ? 'Conectado' : 'Desconectado'];
    if (txt(n.gpu)) detalhes.push('GPU');
    else if (Number(n.cpus) > 0) detalhes.push(`${Number(n.cpus)} CPUs`);
    if (n.voz_stt_pronto || n.voz_tts_pronto) detalhes.push('voz pronta');
    base.push([noId, `${nome} (${detalhes.join(' · ')})`]);
  }
  const valorAtual = txt(atual) || 'auto';
  return opcoesComAtual(base, valorAtual);
}

function resumoStatusNoSelecionado(noId, nosDisponiveis, tipo) {
  const id = txt(noId);
  const listaNos = lista(nosDisponiveis);
  if (!id || id === 'auto') {
    const prontos = listaNos.filter((n) => n.conectado && (tipo === 'tts' ? n.voz_tts_pronto : n.voz_stt_pronto));
    if (prontos.length) {
      const nomes = prontos.map((n) => txt(n.nome, txt(n.maquina, n.no_id))).join(', ');
      return `Sem chave de API. Modo automático usa o melhor nó pronto agora (${nomes}) e cai para o fallback abaixo se ficar offline.`;
    }
    return 'Sem chave de API. Escolhe automaticamente um nó conectado com motor local de voz (Speaches / Whisper / Kokoro); se nenhum estiver ativo, cai para o fallback abaixo.';
  }
  const alvo = listaNos.find((n) => txt(n.no_id) === id);
  if (!alvo) {
    return `Sem chave de API. Nó ${id} não aparece conectado agora; o próximo fallback assume automaticamente.`;
  }
  const nome = txt(alvo.nome, txt(alvo.maquina, id));
  const pronto = tipo === 'tts' ? Boolean(alvo.voz_tts_pronto) : Boolean(alvo.voz_stt_pronto);
  const motor = tipo === 'tts' ? txt(alvo.motor_tts) : txt(alvo.motor_stt);
  if (!alvo.conectado) {
    return `Nó ${nome} está desconectado agora. Quando voltar online ele assume; enquanto isso, o próximo fallback responde.`;
  }
  if (!alvo.suporta_voz) {
    return `Nó ${nome} está conectado, mas o motor instalado nele ainda não anuncia voz pelo túnel. Atualize o motor no nó; até lá o fallback abaixo assume.`;
  }
  if (pronto) {
    return `Nó ${nome} conectado e pronto${motor ? ` (${motor})` : ''}${txt(alvo.gpu) ? ` · GPU ${txt(alvo.gpu)}` : ''}. Sem chave de API.`;
  }
  return `Nó ${nome} está conectado, mas sem motor local de voz detectado em 127.0.0.1:8000 ou 8880. Suba o Speaches/Kokoro nesse nó (guia acima); enquanto isso o fallback abaixo assume.`;
}

function promoverNoNaLista(painel, listaMetodos, tipo, no) {
  const noId = txt(no.no_id);
  const nome = txt(no.nome, txt(no.maquina, noId));
  const idx = listaMetodos.findIndex((m) => m.provedor === 'no_corppane' && txt(m.no_id) === noId);
  if (idx >= 0) {
    const [existente] = listaMetodos.splice(idx, 1);
    existente.ativo = true;
    listaMetodos.unshift(existente);
  } else if (tipo === 'stt') {
    listaMetodos.unshift(normalizarMetodoStt({
      ativo: true,
      rotulo: `Nó ${nome}`,
      provedor: 'no_corppane',
      no_id: noId,
      modelo: 'Systran/faster-whisper-large-v3',
    }, painel));
  } else {
    listaMetodos.unshift(normalizarMetodoTts({
      ativo: true,
      rotulo: `Nó ${nome}`,
      provedor: 'no_corppane',
      no_id: noId,
      modelo: 'speaches-ai/Kokoro-82M-v1.0-ONNX',
      voz: 'pf_dora',
      velocidade: 1,
    }, painel));
  }
  painel.aoMudar();
  avisar(tipo === 'stt'
    ? `Nó ${nome} colocado como 1º Principal para ouvir áudios. Clique em Salvar.`
    : `Nó ${nome} colocado como 1º Principal para narrar respostas. Clique em Salvar.`);
}

function montarPedidoAtivarVozNo(n) {
  const nome = textoLimpoParaPedido(txt(n.nome, txt(n.maquina, txt(n.no_id))), 60);
  const noId = textoLimpoParaPedido(txt(n.no_id), 60);
  const gpu = textoLimpoParaPedido(txt(n.gpu), 80);
  const usarGpu = Boolean(gpu || /4070|4080|4090|3090|rtx|cuda|gpu/i.test(`${nome} ${txt(n.maquina)}`));
  const cmdSugerido = usarGpu
    ? 'docker run -d --restart unless-stopped --name corppane-voz --gpus all -p 127.0.0.1:8000:8000 ghcr.io/speaches-ai/speaches:latest-cuda'
    : 'docker run -d --restart unless-stopped --name corppane-voz -p 127.0.0.1:8000:8000 ghcr.io/speaches-ai/speaches:latest-cpu';
  return [
    `Ativar motor de voz local (STT + TTS) no nó ${nome} (${noId}):`,
    `1. Verifique se Docker está disponível e se há GPU NVIDIA utilizável (nvidia-smi / docker --gpus all${gpu ? `; GPU detectada: ${gpu}` : ''}).`,
    `2. Se já existir container corppane-voz parado, inicie-o; senão suba estritamente em loopback 127.0.0.1:8000: ${cmdSugerido} (caia para :latest-cpu sem --gpus all se o runtime NVIDIA não estiver pronto).`,
    '3. Valide a resposta de http://127.0.0.1:8000/health e confirme se os modelos Faster-Whisper (STT) e Kokoro (TTS) respondem. Nunca exponha a porta fora de 127.0.0.1.',
  ].join('\n');
}

function montarSecaoNosVoz(painel, cfg, nosDisponiveis) {
  const nos = lista(nosDisponiveis);
  if (!painel._vozAtivando) painel._vozAtivando = new Set();
  if (!painel._vozConferindo) painel._vozConferindo = new Set();
  const podeAtivar = podeEscrever();

  const cardsNos = nos.map((n) => {
    const noId = txt(n.no_id);
    const nome = txt(n.nome, txt(n.maquina, noId));
    const sttOk = Boolean(n.conectado && n.voz_stt_pronto);
    const ttsOk = Boolean(n.conectado && n.voz_tts_pronto);
    const ativando = painel._vozAtivando.has(noId);
    const conferindo = painel._vozConferindo.has(noId);

    const btAtivar = n.conectado && !(sttOk && ttsOk) && podeAtivar
      ? botao(ativando ? 'Instalação enviada' : 'Instalar / subir voz (1 clique)', {
        classe: 'pequeno primario',
        'data-acao': 'no-ativar-voz',
        'data-no-id': noId,
        disabled: ativando,
      }, async () => {
        painel._vozAtivando.add(noId);
        painel.aoMudar();
        try {
          const corpo = {
            texto: montarPedidoAtivarVozNo(n),
            area: estado.areaAtiva || 'trabalho',
            no_id: noId,
          };
          const { dados } = await mudar('POST', '/api/orq/itens', corpo);
          const pedId = txt(dados && dados.id);
          avisar(`Pedido${pedId ? ` #${pedId}` : ''} enviado para instalar e subir voz local em ${nome}.`);
        } catch (e) {
          painel._vozAtivando.delete(noId);
          avisar(textoErro(e), true);
        }
        painel.aoMudar();
      })
      : null;

    const btConferir = n.conectado && n.suporta_voz
      ? botao(conferindo ? 'Conferindo…' : 'Conferir', {
        classe: 'pequeno fantasma',
        icone: iconeSeguro('recarregar'),
        'data-acao': 'no-conferir-voz',
        'data-no-id': noId,
        disabled: conferindo,
      }, async () => {
        painel._vozConferindo.add(noId);
        painel.aoMudar();
        try {
          await ler(`${C}/voz?conferir_no=${enc(noId)}`);
          avisar(`Estado de voz de ${nome} atualizado.`);
          if (painel.rec && typeof painel.rec.carregar === 'function') painel.rec.carregar(true);
        } catch (e) {
          avisar(textoErro(e), true);
        } finally {
          painel._vozConferindo.delete(noId);
          painel.aoMudar();
        }
      })
      : null;

    const btStt = botao('Usar para ouvir', {
      classe: 'pequeno',
      'data-acao': 'no-usar-stt',
      'data-no-id': noId,
    }, () => promoverNoNaLista(painel, cfg.stt.metodos, 'stt', n));
    const btTts = botao('Usar para narrar', {
      classe: 'pequeno',
      'data-acao': 'no-usar-tts',
      'data-no-id': noId,
    }, () => promoverNoNaLista(painel, cfg.tts.metodos, 'tts', n));

    return h('article.n4t-voz-no-card', {
      'data-voz-no-card': noId,
      'data-conectado': n.conectado ? 'true' : 'false',
    },
      h('div.n4t-voz-no-cab',
        h('div.n4t-voz-no-id',
          h('strong', nome),
          h('span.n4t-voz-pilula', { 'data-tom': n.conectado ? 'ok' : 'neutro' }, n.conectado ? 'Conectado' : 'Desconectado'),
        ),
        h('div.n4t-voz-no-acoes', btAtivar, btConferir, btStt, btTts),
      ),
      h('p.apoio', formatarHardwareNo(n)),
      txt(n.gpu)
        ? h('p.n4t-voz-gpu', 'GPU detectada: ', h('strong', txt(n.gpu)))
        : null,
      h('div.n4t-voz-no-pilulas',
        h('span.n4t-voz-pilula', { 'data-tom': sttOk ? 'ok' : 'aviso' },
          sttOk ? `Ouvir (STT): Pronto${txt(n.motor_stt) ? ` (${txt(n.motor_stt)})` : ''}` : 'Ouvir (STT): Sem motor local'),
        h('span.n4t-voz-pilula', { 'data-tom': ttsOk ? 'ok' : 'aviso' },
          ttsOk ? `Narrar (TTS): Pronto${txt(n.motor_tts) ? ` (${txt(n.motor_tts)})` : ''}` : 'Narrar (TTS): Sem motor local'),
      ),
      n.conectado && !n.suporta_voz
        ? h('p.apoio', 'Motor deste nó ainda não anuncia voz pelo túnel; atualize o motor nele para ativar o envio direto.')
        : null,
    );
  });

  const guia = h('details.n4t-voz-guia',
    h('summary', 'Como ativar voz local (GPU ou CPU) em um nó do CorpPane'),
    h('p.apoio', 'O nó processa transcrição (Faster-Whisper) e voz narrada (Kokoro / Piper) localmente em loopback (127.0.0.1), passando pelo túnel autenticado do CorpPane sem abrir porta externa.'),
    h('p.apoio', '1. Na máquina do nó (ex.: notebook com GPU NVIDIA), suba um motor OpenAI-compatível na porta 8000 (STT + TTS juntos):'),
    h('pre.n4t-voz-cmd', h('code', CMD_DOCKER_SPEACHES)),
    h('p.apoio', 'Sem GPU, remova --gpus all e troque :latest-cuda por :latest-cpu. Também funciona com Kokoro-FastAPI em 127.0.0.1:8880 ou apontando CORPPANE_VOZ_URL no nó.'),
    h('p.apoio', '2. Coloque o nó como 1º Principal acima e mantenha uma API (AssemblyAI / ElevenLabs) ou a voz do navegador logo abaixo como 2º Fallback para quando a máquina estiver desligada.'),
  );

  const temPronto = nos.some((n) => n && n.conectado && (n.voz_stt_pronto || n.voz_tts_pronto));
  return h('details.cartao.cfg-bloco.n4t-detalhe-tecnico', {
    'aria-label': 'Processamento nas máquinas e nós do CorpPane',
    'data-voz-nos': '1',
    open: temPronto ? true : undefined,
  },
    h('summary', nos.length ? `Máquinas com GPU/CPU (${nos.length})` : 'Máquinas com GPU/CPU (nenhuma conectada)'),
    h('div.n4t-detalhe-corpo',
      h('p.apoio', 'Gere voz narrada (TTS) e transcreva áudios (STT) usando GPU/CPU dos seus nós conectados, com fallback automático para API ou navegador.'),
      nos.length
        ? h('div.n4t-voz-nos-grid', cardsNos)
        : h('div.n4t-vazio-cta',
          h('p.apoio', 'Nenhuma máquina conectada nesta conta ainda. Pareie em Conexões › Máquinas para processar voz localmente.'),
          h('a.botao.pequeno', { href: '/conexoes/servidores/parear', 'data-acao': 'voz-ir-maquinas' }, 'Abrir Conexões › Máquinas'),
        ),
      guia,
    ),
  );
}

function montarCardStt({ painel, m, i, total, sttSrv, provOpts, metasStt, nosDisponiveis }) {
  const aoMudar = () => painel.aoMudar();
  const meta = metasStt.find((p) => txt(p.id) === m.provedor) || {};
  const ehNo = m.provedor === 'no_corppane';
  const precisaChave = m.provedor !== 'local' && !ehNo;
  const seg = obterSegredo(painel._segSttMap, m._uid, `Chave de API (${rotuloPrioridadeVoz(i)})`, `stt_chave_${m._uid}`);

  const inpRotulo = h('input.campo', {
    type: 'text',
    value: m.rotulo,
    maxlength: '60',
    placeholder: 'Rótulo opcional (ex.: Principal)',
    autocomplete: 'off',
    'aria-label': `Rótulo opcional do método ${i + 1} de transcrição`,
    'data-stt-rotulo': String(i),
  });
  const syncRotulo = () => { m.rotulo = inpRotulo.value; };
  inpRotulo.addEventListener('input', syncRotulo);
  inpRotulo.addEventListener('change', syncRotulo);

  const selProv = seletor(`Provedor de transcrição (${i + 1})`, opcoesComAtual(provOpts, m.provedor), m.provedor, {
    'data-stt-provedor': m.provedor,
    'data-stt-idx': String(i),
  });
  selProv.addEventListener('change', () => {
    m.provedor = selProv.value;
    m.remover_chave = false;
    aoMudar();
  });

  const selNo = ehNo
    ? seletor(`Nó do CorpPane para transcrição (${i + 1})`, opcoesNosVoz(nosDisponiveis, m.no_id), txt(m.no_id) || 'auto', {
      'data-stt-no': String(i),
    })
    : null;
  if (selNo) {
    selNo.addEventListener('change', () => {
      m.no_id = selNo.value === 'auto' ? '' : selNo.value;
      aoMudar();
    });
  }

  const inpModelo = h('input.campo.mono', {
    type: 'text',
    value: m.modelo,
    maxlength: '120',
    placeholder: txt(meta.modelo_padrao, ehNo ? 'Systran/faster-whisper-large-v3' : 'padrão do provedor'),
    autocomplete: 'off',
    'aria-label': `Modelo de transcrição (${i + 1})`,
    'data-stt-modelo': String(i),
  });
  const syncModelo = () => { m.modelo = inpModelo.value.trim(); };
  inpModelo.addEventListener('input', syncModelo);
  inpModelo.addEventListener('change', syncModelo);

  const chaveBloco = precisaChave
    ? h('div.n4t-voz-chave-box',
      m.chave_configurada && !m.remover_chave
        ? h('p.apoio', 'Chave guardada: ', h('span.mono', txt(m.chave_sufixo, '••••')), ' ',
          botao('Remover chave', {
            classe: 'fantasma pequeno',
            'data-acao': 'remover-chave-stt',
            'data-idx': String(i),
          }, () => { m.remover_chave = true; aoMudar(); }))
        : h('p.apoio', m.remover_chave ? 'A chave será removida ao salvar.' : 'Nenhuma chave configurada para este provedor.'),
      seg.el)
    : ehNo
      ? h('p.apoio', resumoStatusNoSelecionado(m.no_id, nosDisponiveis, 'stt'))
      : h('p.apoio', sttSrv.modelo_local_disponivel
        ? 'Modelo local disponível no servidor principal do CorpPane. Para rodar na GPU/CPU de outra máquina, escolha "Nó do CorpPane".'
        : 'Motor local desligado no servidor principal; escolha "Nó do CorpPane" (sua máquina/GPU) ou adicione uma API abaixo para fallback.');

  const btSubir = botao('↑', {
    classe: 'pequeno fantasma',
    rotuloAria: `Subir prioridade do método ${i + 1} de transcrição`,
    'data-acao': 'stt-subir',
    'data-idx': String(i),
    disabled: i === 0 ? true : undefined,
  }, () => { if (moverMetodo(painel.rascunho.stt.metodos, i, -1)) aoMudar(); });

  const btDescer = botao('↓', {
    classe: 'pequeno fantasma',
    rotuloAria: `Descer prioridade do método ${i + 1} de transcrição`,
    'data-acao': 'stt-descer',
    'data-idx': String(i),
    disabled: i >= total - 1 ? true : undefined,
  }, () => { if (moverMetodo(painel.rascunho.stt.metodos, i, 1)) aoMudar(); });

  const btRemover = botao('Remover', {
    classe: 'pequeno fantasma',
    rotuloAria: `Remover método ${i + 1} de transcrição`,
    'data-acao': 'stt-remover',
    'data-idx': String(i),
  }, () => {
    painel.rascunho.stt.metodos.splice(i, 1);
    painel._segSttMap.delete(m._uid);
    aoMudar();
  });

  return h('article.n4t-voz-card', {
    'data-voz-tipo': 'stt',
    'data-voz-idx': String(i),
    'data-ativo': m.ativo ? 'true' : 'false',
  },
    h('div.n4t-voz-card-cab',
      h('div.n4t-voz-ordem',
        h('span.n4t-voz-badge', { 'data-principal': i === 0 ? '1' : '0' }, rotuloPrioridadeVoz(i)),
        interruptor(`Ativar método ${i + 1} de transcrição`, m.ativo, (v) => { m.ativo = v; aoMudar(); }, { id: `stt-ativo-${i}` }),
        h('span.apoio', m.ativo ? 'Ativo' : 'Desativado'),
      ),
      h('div.n4t-voz-card-acoes', btSubir, btDescer, btRemover),
    ),
    h('div.n4t-voz-campos',
      h('label.rotulo', 'Rótulo (opcional)', inpRotulo),
      h('label.rotulo', 'Provedor', selProv),
      ehNo ? h('label.rotulo', 'Máquina / nó', selNo) : null,
      (precisaChave || ehNo) ? h('label.rotulo', 'Modelo (opcional)', inpModelo) : null,
    ),
    blocoConviteProvedor(m.provedor, meta),
    chaveBloco,
  );
}

function montarCardTts({ painel, m, i, total, sttMetodos, provOpts, metasTts, nosDisponiveis }) {
  const aoMudar = () => painel.aoMudar();
  const meta = metasTts.find((p) => txt(p.id) === m.provedor) || {};
  const ehNo = m.provedor === 'no_corppane';
  const precisaChave = m.provedor !== 'navegador' && !ehNo;
  const seg = obterSegredo(painel._segTtsMap, m._uid, `Chave de API (${rotuloPrioridadeVoz(i)})`, `tts_chave_${m._uid}`);

  const inpRotulo = h('input.campo', {
    type: 'text',
    value: m.rotulo,
    maxlength: '60',
    placeholder: 'Rótulo opcional (ex.: Voz natural)',
    autocomplete: 'off',
    'aria-label': `Rótulo opcional do método ${i + 1} de leitura`,
    'data-tts-rotulo': String(i),
  });
  const syncRotulo = () => { m.rotulo = inpRotulo.value; };
  inpRotulo.addEventListener('input', syncRotulo);
  inpRotulo.addEventListener('change', syncRotulo);

  const selProv = seletor(`Provedor de leitura (${i + 1})`, opcoesComAtual(provOpts, m.provedor), m.provedor, {
    'data-tts-provedor': m.provedor,
    'data-tts-idx': String(i),
  });
  selProv.addEventListener('change', () => {
    m.provedor = selProv.value;
    m.remover_chave = false;
    aoMudar();
  });

  const selNo = ehNo
    ? seletor(`Nó do CorpPane para leitura (${i + 1})`, opcoesNosVoz(nosDisponiveis, m.no_id), txt(m.no_id) || 'auto', {
      'data-tts-no': String(i),
    })
    : null;
  if (selNo) {
    selNo.addEventListener('change', () => {
      m.no_id = selNo.value === 'auto' ? '' : selNo.value;
      aoMudar();
    });
  }

  const inpModelo = h('input.campo.mono', {
    type: 'text',
    value: m.modelo,
    maxlength: '120',
    placeholder: txt(meta.modelo_padrao, ehNo ? 'speaches-ai/Kokoro-82M-v1.0-ONNX' : 'padrão'),
    autocomplete: 'off',
    'aria-label': `Modelo de voz (${i + 1})`,
    'data-tts-modelo': String(i),
  });
  const syncModelo = () => { m.modelo = inpModelo.value.trim(); };
  inpModelo.addEventListener('input', syncModelo);
  inpModelo.addEventListener('change', syncModelo);

  const inpVoz = h('input.campo.mono', {
    type: 'text',
    value: m.voz,
    maxlength: '120',
    placeholder: txt(meta.voz_padrao, ehNo ? 'pf_dora' : 'ID ou nome da voz'),
    autocomplete: 'off',
    'aria-label': `Voz ou voice_id (${i + 1})`,
    'data-tts-voz': String(i),
  });
  const syncVoz = () => { m.voz = inpVoz.value.trim(); };
  inpVoz.addEventListener('input', syncVoz);
  inpVoz.addEventListener('change', syncVoz);

  const selVel = seletor(`Velocidade (${i + 1})`, VELS_VOZ, m.velocidade, {
    'data-tts-velocidade': String(i),
  });
  selVel.addEventListener('change', () => { m.velocidade = selVel.value; });

  const sttMesmoProv = sttMetodos.find((s) => s.provedor === m.provedor && s.provedor !== 'local' && s.provedor !== 'no_corppane');
  const sttTemChaveMesmoProv = sttMetodos.find((s) => {
    if (s.provedor !== m.provedor || s.provedor === 'local' || s.provedor === 'no_corppane') return false;
    const segStt = painel._segSttMap.get(s._uid);
    const digitada = segStt && segStt.input && segStt.input.value;
    return (s.chave_configurada && !s.remover_chave) || Boolean(digitada);
  });

  const avisoReusoStt = sttTemChaveMesmoProv
    ? `Reaproveita automaticamente a chave STT de ${txt(meta.nome, m.provedor)} (${txt(sttTemChaveMesmoProv.chave_sufixo, '••••')}) se deixar vazio.`
    : sttMesmoProv
      ? 'Se deixar vazio, pode reaproveitar a chave STT do mesmo provedor.'
      : 'Informe a chave de API deste provedor de voz.';

  const chaveBloco = precisaChave
    ? h('div.n4t-voz-chave-box',
      m.chave_configurada && !m.remover_chave
        ? h('p.apoio',
          m.chave_herdada_stt ? 'Chave herdada do STT: ' : 'Chave guardada: ',
          h('span.mono', txt(m.chave_sufixo, '••••')), ' ',
          !m.chave_herdada_stt && sttMesmoProv ? '(pode reaproveitar a chave STT do mesmo provedor) ' : '',
          botao(m.chave_herdada_stt ? 'Desligar herança' : 'Remover chave', {
            classe: 'fantasma pequeno',
            'data-acao': 'remover-chave-tts',
            'data-idx': String(i),
          }, () => { m.remover_chave = true; aoMudar(); }))
        : h('p.apoio', m.remover_chave
          ? (m.chave_herdada_stt ? 'A herança da chave STT será desligada ao salvar.' : 'A chave será removida ao salvar.')
          : avisoReusoStt),
      seg.el)
    : ehNo
      ? h('p.apoio', resumoStatusNoSelecionado(m.no_id, nosDisponiveis, 'tts'))
      : h('p.apoio', 'Usa a síntese de voz nativa do próprio navegador, sem chave de API e sem usar um nó.');

  const btSubir = botao('↑', {
    classe: 'pequeno fantasma',
    rotuloAria: `Subir prioridade do método ${i + 1} de leitura`,
    'data-acao': 'tts-subir',
    'data-idx': String(i),
    disabled: i === 0 ? true : undefined,
  }, () => { if (moverMetodo(painel.rascunho.tts.metodos, i, -1)) aoMudar(); });

  const btDescer = botao('↓', {
    classe: 'pequeno fantasma',
    rotuloAria: `Descer prioridade do método ${i + 1} de leitura`,
    'data-acao': 'tts-descer',
    'data-idx': String(i),
    disabled: i >= total - 1 ? true : undefined,
  }, () => { if (moverMetodo(painel.rascunho.tts.metodos, i, 1)) aoMudar(); });

  const btRemover = botao('Remover', {
    classe: 'pequeno fantasma',
    rotuloAria: `Remover método ${i + 1} de leitura`,
    'data-acao': 'tts-remover',
    'data-idx': String(i),
  }, () => {
    painel.rascunho.tts.metodos.splice(i, 1);
    painel._segTtsMap.delete(m._uid);
    aoMudar();
  });

  return h('article.n4t-voz-card', {
    'data-voz-tipo': 'tts',
    'data-voz-idx': String(i),
    'data-ativo': m.ativo ? 'true' : 'false',
  },
    h('div.n4t-voz-card-cab',
      h('div.n4t-voz-ordem',
        h('span.n4t-voz-badge', { 'data-principal': i === 0 ? '1' : '0' }, rotuloPrioridadeVoz(i)),
        interruptor(`Ativar método ${i + 1} de leitura`, m.ativo, (v) => { m.ativo = v; aoMudar(); }, { id: `tts-ativo-${i}` }),
        h('span.apoio', m.ativo ? 'Ativo' : 'Desativado'),
      ),
      h('div.n4t-voz-card-acoes', btSubir, btDescer, btRemover),
    ),
    h('div.n4t-voz-campos',
      h('label.rotulo', 'Rótulo (opcional)', inpRotulo),
      h('label.rotulo', 'Provedor de voz', selProv),
      ehNo ? h('label.rotulo', 'Máquina / nó', selNo) : null,
      (precisaChave || ehNo) ? h('label.rotulo', 'Modelo', inpModelo) : null,
      h('label.rotulo', 'Voz (voice_id ou nome)', inpVoz),
      h('label.rotulo', 'Velocidade', selVel),
    ),
    blocoConviteProvedor(m.provedor, meta),
    chaveBloco,
  );
}

/**
 * Monta o painel completo de Voz multi-provedor com fallback ordenado para `PainelDitado`.
 * Devolve um array de nós DOM pronto para `limpar(raiz, montarPainelVozMulti(painel, d))`.
 */
export function montarPainelVozMulti(painel, d) {
  carregarCssN4();
  carregarCssVoz();
  garantirEstadoPainel(painel);

  const dados = obj(d);
  const etag = txt(dados.etag, 'vz1');
  const sttSrv = obj(dados.stt);

  if (!painel.rascunho || painel.etagRascunho !== etag) {
    painel.etagRascunho = etag;
    painel._segSttMap.clear();
    painel._segTtsMap.clear();
    painel.rascunho = normalizarConfigVoz(dados, painel);
  }

  const cfg = painel.rascunho;
  const metasStt = lista(dados.provedores_stt);
  const metasTts = lista(dados.provedores_tts);
  const nosDisponiveis = lista(dados.nos_disponiveis);
  const provSttOpts = metasStt.length ? metasStt.map((p) => [txt(p.id), txt(p.nome, p.id)]) : PROVS_STT_FALLBACK;
  const provTtsOpts = metasTts.length ? metasTts.map((p) => [txt(p.id), txt(p.nome, p.id)]) : PROVS_TTS_FALLBACK;

  const cardsStt = cfg.stt.metodos.map((m, i) => montarCardStt({
    painel, m, i, total: cfg.stt.metodos.length, sttSrv, provOpts: provSttOpts, metasStt, nosDisponiveis,
  }));
  const cardsTts = cfg.tts.metodos.map((m, i) => montarCardTts({
    painel, m, i, total: cfg.tts.metodos.length, sttMetodos: cfg.stt.metodos, provOpts: provTtsOpts, metasTts, nosDisponiveis,
  }));

  const btAddStt = botao('+ Adicionar método de transcrição', {
    classe: 'pequeno',
    'data-acao': 'stt-adicionar',
  }, () => {
    const jaTemLocal = cfg.stt.metodos.some((x) => x.provedor === 'local');
    cfg.stt.metodos.push(normalizarMetodoStt({ ativo: true, provedor: jaTemLocal ? 'assemblyai' : 'local' }, painel));
    painel.aoMudar();
  });

  const btAddTts = botao('+ Adicionar método de leitura', {
    classe: 'pequeno',
    'data-acao': 'tts-adicionar',
  }, () => {
    const jaTemNav = cfg.tts.metodos.some((x) => x.provedor === 'navegador');
    cfg.tts.metodos.push(normalizarMetodoTts({ ativo: true, provedor: jaTemNav ? 'elevenlabs' : 'navegador', velocidade: 1 }, painel));
    painel.aoMudar();
  });

  const statusTesteVoz = h('p.n4t-voz-teste-status', {
    'aria-live': 'polite',
    'data-teste-voz-status': '1',
    'data-fallback': painel._testeVozFallback ? '1' : '0',
    hidden: !painel._testeVozTexto ? true : undefined,
  }, txt(painel._testeVozTexto));

  const btTestarVoz = botao('Testar voz', {
    classe: 'pequeno',
    icone: iconeSeguro('altoFalante'),
    'data-acao': 'testar-voz',
  }, async () => {
    const ttsAtivo = cfg.tts.metodos.find((m) => m.ativo) || cfg.tts.metodos[0];
    const vel = ttsAtivo ? (Number(ttsAtivo.velocidade) || 1) : 1;
    const voz = ttsAtivo ? txt(ttsAtivo.voz) : '';
    try {
      const m = await import('./n3a-narrador.js');
      const res = await m.ouvirTexto('Voz do CorpPane configurada e pronta para uso.', { velocidade: vel, voz });
      const prov = txt(res && res.provedor, ttsAtivo ? ttsAtivo.provedor : 'navegador');
      const fb = Boolean(res && res.fallback);
      const msg = fb
        ? `Voz respondida por ${prov} (fallback automático ativo).`
        : `Voz respondida por ${prov}.`;
      painel._testeVozTexto = msg;
      painel._testeVozFallback = fb;
      statusTesteVoz.textContent = msg;
      statusTesteVoz.setAttribute('data-fallback', fb ? '1' : '0');
      statusTesteVoz.hidden = false;
      avisar(msg);
    } catch (e) {
      avisar(textoErro(e), true);
    }
  });

  const selIdioma = seletor('Idioma principal', IDIOMAS_VOZ, cfg.idioma, { 'data-voz-idioma': cfg.idioma });
  selIdioma.addEventListener('change', () => { cfg.idioma = selIdioma.value; });

  const atalho = h('input.campo.mono', {
    type: 'text',
    value: cfg.atalho,
    maxlength: '24',
    autocomplete: 'off',
    'aria-label': 'Atalho de teclado',
    'data-voz-atalho': '1',
  });
  const syncAtalho = () => { cfg.atalho = atalho.value.trim(); };
  atalho.addEventListener('input', syncAtalho);
  atalho.addEventListener('change', syncAtalho);

  const canvas = h('canvas.n4t-medidor', { width: '280', height: '24', role: 'img', 'aria-label': 'Nível do microfone' });
  const btMic = botao('Testar microfone', {
    classe: 'pequeno',
    icone: iconeSeguro('microfone'),
    'data-acao': 'testar-mic',
  }, () => {
    if (painel.mic) {
      if (typeof painel.pararMic === 'function') painel.pararMic(btMic);
      else pararMicFallback(painel, btMic);
    } else if (typeof painel.testarMic === 'function') {
      painel.testarMic(canvas, btMic);
    } else {
      testarMicFallback(painel, canvas, btMic);
    }
  });

  const msgSalvar = h('span.n4t-barra-salvar-msg', { role: 'status', 'aria-live': 'polite' }, 'Tudo salvo.');
  const btDescartar = botao('Descartar', {
    classe: 'fantasma pequeno',
    'data-acao': 'salvar-ditado-descartar',
    hidden: true,
  }, () => {
    painel.rascunho = null;
    if (painel.rec && typeof painel.rec.carregar === 'function') painel.rec.carregar(true);
    else painel.aoMudar();
  });
  const barraSalvarEl = h('div.n4t-barra-salvar', { 'data-barra-salvar': 'salvar-ditado', 'data-sujo': '0' },
    msgSalvar,
    h('div.acoes', btDescartar, null),
  );
  const marcarSujoVoz = () => {
    barraSalvarEl.removeAttribute('data-salvo');
    barraSalvarEl.setAttribute('data-sujo', '1');
    msgSalvar.textContent = 'Alterações não salvas';
    btDescartar.hidden = false;
  };
  selIdioma.addEventListener('change', marcarSujoVoz);
  atalho.addEventListener('input', marcarSujoVoz);

  const btSalvar = botao('Salvar', { classe: 'primario', 'data-acao': 'salvar-ditado' }, async () => {
    const corpo = montarCorpoSalvarVoz(cfg, {
      etag,
      lerChaveStt: (m) => {
        const s = painel._segSttMap.get(m._uid);
        return s ? s.lerEZerar() : '';
      },
      lerChaveTts: (m) => {
        const s = painel._segTtsMap.get(m._uid);
        return s ? s.lerEZerar() : '';
      },
    });
    try {
      const r = await mudar('PUT', `${C}/voz`, corpo);
      const res = r && r.dados ? r.dados : null;
      import('./n3a-narrador.js').then((m) => m.invalCacheVoz && m.invalCacheVoz(res)).catch(() => {});
      barraSalvarEl.setAttribute('data-sujo', '0');
      barraSalvarEl.setAttribute('data-salvo', '1');
      msgSalvar.textContent = 'Salvo ✓';
      btDescartar.hidden = true;
      avisar('Configurações de voz salvas.');
      painel.rascunho = null;
      if (painel.rec && typeof painel.rec.carregar === 'function') painel.rec.carregar(true);
    } catch (e) {
      avisar(textoErro(e), true);
    }
  });
  barraSalvarEl.lastChild.replaceChildren(btDescartar, btSalvar);

  const sttAtivo = cfg.stt.metodos.find((m) => m.ativo);
  const ttsAtivo = cfg.tts.metodos.find((m) => m.ativo);
  const resumoVoz = h('div.n4t-resumo.n4t-voz-resumo', { role: 'list', 'aria-label': 'Resumo de voz' },
    h('div.n4t-resumo-item', { role: 'listitem' }, h('span.apoio', 'Ouvir (STT)'), h('strong', sttAtivo ? sttAtivo.provedor : 'desligado')),
    h('div.n4t-resumo-item', { role: 'listitem' }, h('span.apoio', 'Narrar (TTS)'), h('strong', ttsAtivo ? ttsAtivo.provedor : 'desligado')),
    h('div.n4t-resumo-item', { role: 'listitem' }, h('span.apoio', 'Atalho'), h('strong.mono', cfg.atalho || 'Alt+D')),
  );

  return [
    cabSecao('Voz', 'Entrada por áudio e voz narrada com fallback automático.',
      h('div.acoes', btTestarVoz, btMic)),
    resumoVoz,
    statusTesteVoz,
    montarSecaoNosVoz(painel, cfg, nosDisponiveis),
    h('section.cartao.cfg-bloco', { 'aria-label': 'Transcrição (áudio para texto)' },
      h('h2', 'Transcrição (falar e enviar áudio)'),
      h('p.apoio', 'Ordem de prioridade: tenta do 1º Principal em diante até um nó, API ou motor local responder.'),
      h('div.n4t-voz-lista', { 'data-voz-lista': 'stt' },
        cardsStt.length ? cardsStt : h('p.apoio', 'Nenhum método de transcrição na lista. Adicione um método abaixo.')),
      h('div.acoes', btAddStt)),
    h('section.cartao.cfg-bloco', { 'aria-label': 'Leitura em voz alta (texto para áudio)' },
      h('h2', 'Leitura em voz alta (ouvir textos)'),
      h('p.apoio', 'Ordem de prioridade: se um provedor falhar, cai para o próximo e para a voz do navegador.'),
      h('div.n4t-voz-lista', { 'data-voz-lista': 'tts' },
        cardsTts.length ? cardsTts : h('p.apoio', 'Nenhum método de leitura na lista (leitura em voz alta desligada).')),
      h('div.acoes', btAddTts)),
    h('details.cartao.cfg-bloco.n4t-detalhe-tecnico', { 'aria-label': 'Ajustes de voz', 'data-detalhe': 'voz-ajustes' },
      h('summary', 'Ajustes gerais'),
      h('div.n4t-detalhe-corpo',
        h('label.rotulo', 'Idioma principal', selIdioma),
        h('div.n4t-linha', h('span', 'Pontuação automática'), interruptor('Pontuação automática', cfg.pontuacao, (v) => { cfg.pontuacao = v; marcarSujoVoz(); }, { id: 'pontuacao' })),
        h('div.n4t-linha', h('span', 'Aprender nomes dos projetos e do time'), interruptor('Vocabulário', cfg.vocabulario, (v) => { cfg.vocabulario = v; marcarSujoVoz(); }, { id: 'vocabulario' })),
        h('div.n4t-linha', h('span', 'Ler respostas novas automaticamente'), interruptor('Auto-ler respostas', cfg.auto_ler_respostas, (v) => { cfg.auto_ler_respostas = v; marcarSujoVoz(); }, { id: 'auto-ler' })),
        h('label.rotulo', 'Atalho para falar', atalho))),
    h('details.cartao.cfg-bloco.n4t-detalhe-tecnico', { 'aria-label': 'Microfone', 'data-detalhe': 'voz-mic' },
      h('summary', 'Microfone e teste de nível'),
      h('div.n4t-detalhe-corpo',
        h('p.apoio', 'O teste fica só neste navegador e ajuda a conferir o nível de entrada.'),
        canvas)),
    barraSalvarEl,
  ];
}

const PROVS_STT_FALLBACK = PROVS_STT_VOZ;
const PROVS_TTS_FALLBACK = PROVS_TTS_VOZ;
