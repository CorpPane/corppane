// Painel de Voz multi-provedor com fallback ordenado (Transcrição STT + Leitura TTS).
// Carregado sob demanda (lazy, <= 60 KiB). CSP C-8 / Trusted Types: zero estilo inline, zero HTML bruto.

import { h, botao, icone } from '../dom.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import { urlSegura } from '../formatar.js';
import {
  carregarCssN4, lista, obj, mudar, textoErro, interruptor, seletor, campoSegredo, cabSecao,
} from './n4t-comum.js';

const C = '/api/v1/config';
const URL_CONVITE_ASSEMBLYAI = ['https:', '', 'assemblyai.cello.so', 'b73f5cpgioa'].join('/');

export const PROVS_STT_VOZ = [
  ['local', 'Modelo local no servidor'],
  ['assemblyai', 'AssemblyAI'],
  ['elevenlabs', 'ElevenLabs (Scribe)'],
  ['openai', 'OpenAI (Whisper / GPT-4o)'],
  ['groq', 'Groq (Whisper Turbo)'],
  ['deepgram', 'Deepgram (Nova)'],
  ['gemini', 'Google Gemini (Áudio)'],
];

export const PROVS_TTS_VOZ = [
  ['elevenlabs', 'ElevenLabs'],
  ['openai', 'OpenAI (TTS)'],
  ['gemini', 'Google Gemini (TTS)'],
  ['navegador', 'Voz do navegador'],
];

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
    return {
      id: txt(m.id || m._uid) || `stt-${idx + 1}`,
      prioridade: idx + 1,
      ativo: Boolean(m.ativo),
      ...(txt(m.rotulo).trim() ? { rotulo: txt(m.rotulo).trim() } : {}),
      provedor: txt(m.provedor, 'local'),
      modelo: txt(m.modelo).trim(),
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
    return {
      id: txt(m.id || m._uid) || `tts-${idx + 1}`,
      prioridade: idx + 1,
      ativo: Boolean(m.ativo),
      ...(txt(m.rotulo).trim() ? { rotulo: txt(m.rotulo).trim() } : {}),
      provedor: txt(m.provedor, 'navegador'),
      modelo: txt(m.modelo).trim(),
      voz: txt(m.voz).trim(),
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
      ...(sttAtivo && sttAtivo.nova_chave ? { nova_chave: sttAtivo.nova_chave } : {}),
      ...(sttAtivo && sttAtivo.remover_chave ? { remover_chave: true } : {}),
      metodos: sttMetodos,
    },
    tts: {
      modo: ttsModo,
      provedor: ttsAtivo ? ttsAtivo.provedor : 'navegador',
      modelo: ttsAtivo ? ttsAtivo.modelo : '',
      voz: ttsAtivo ? ttsAtivo.voz : '',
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

function montarCardStt({ painel, m, i, total, sttSrv, provOpts, metasStt }) {
  const aoMudar = () => painel.aoMudar();
  const meta = metasStt.find((p) => txt(p.id) === m.provedor) || {};
  const precisaChave = m.provedor !== 'local';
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

  const inpModelo = h('input.campo.mono', {
    type: 'text',
    value: m.modelo,
    maxlength: '120',
    placeholder: txt(meta.modelo_padrao, 'padrão do provedor'),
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
    : h('p.apoio', sttSrv.modelo_local_disponivel
      ? 'Modelo local disponível no servidor.'
      : 'Motor local desligado no servidor; adicione ou selecione uma API abaixo para fallback.');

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
      precisaChave ? h('label.rotulo', 'Modelo (opcional)', inpModelo) : null,
    ),
    blocoConviteProvedor(m.provedor, meta),
    chaveBloco,
  );
}

function montarCardTts({ painel, m, i, total, sttMetodos, provOpts, metasTts }) {
  const aoMudar = () => painel.aoMudar();
  const meta = metasTts.find((p) => txt(p.id) === m.provedor) || {};
  const precisaChave = m.provedor !== 'navegador';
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

  const inpModelo = h('input.campo.mono', {
    type: 'text',
    value: m.modelo,
    maxlength: '120',
    placeholder: txt(meta.modelo_padrao, 'padrão'),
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
    placeholder: txt(meta.voz_padrao, 'ID ou nome da voz'),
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

  const sttMesmoProv = sttMetodos.find((s) => s.provedor === m.provedor && s.provedor !== 'local');
  const sttTemChaveMesmoProv = sttMetodos.find((s) => {
    if (s.provedor !== m.provedor || s.provedor === 'local') return false;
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
    : h('p.apoio', 'Usa a síntese de voz local do próprio navegador, sem chave de API.');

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
      precisaChave ? h('label.rotulo', 'Modelo', inpModelo) : null,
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
  const provSttOpts = metasStt.length ? metasStt.map((p) => [txt(p.id), txt(p.nome, p.id)]) : PROVS_STT_FALLBACK;
  const provTtsOpts = metasTts.length ? metasTts.map((p) => [txt(p.id), txt(p.nome, p.id)]) : PROVS_TTS_FALLBACK;

  const cardsStt = cfg.stt.metodos.map((m, i) => montarCardStt({
    painel, m, i, total: cfg.stt.metodos.length, sttSrv, provOpts: provSttOpts, metasStt,
  }));
  const cardsTts = cfg.tts.metodos.map((m, i) => montarCardTts({
    painel, m, i, total: cfg.tts.metodos.length, sttMetodos: cfg.stt.metodos, provOpts: provTtsOpts, metasTts,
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
      avisar('Configurações de voz salvas.');
      painel.rascunho = null;
      if (painel.rec && typeof painel.rec.carregar === 'function') painel.rec.carregar(true);
    } catch (e) {
      avisar(textoErro(e), true);
    }
  });

  return [
    cabSecao('Voz', 'Entrada por áudio (microfone ou arquivo) e leitura em voz alta das respostas com fallback ordenado.'),
    h('section.cartao.cfg-bloco', { 'aria-label': 'Transcrição (áudio para texto)' },
      h('h2', 'Transcrição (falar e enviar áudio)'),
      h('p.apoio', 'Ordem de prioridade: tenta do 1º Principal em diante até um provedor responder.'),
      h('div.n4t-voz-lista', { 'data-voz-lista': 'stt' },
        cardsStt.length ? cardsStt : h('p.apoio', 'Nenhum método de transcrição na lista. Adicione um método abaixo.')),
      h('div.acoes', btAddStt)),
    h('section.cartao.cfg-bloco', { 'aria-label': 'Leitura em voz alta (texto para áudio)' },
      h('h2', 'Leitura em voz alta (ouvir textos)'),
      h('p.apoio', 'Ordem de prioridade: se um provedor falhar, cai para o próximo e para a voz do navegador.'),
      h('div.n4t-voz-lista', { 'data-voz-lista': 'tts' },
        cardsTts.length ? cardsTts : h('p.apoio', 'Nenhum método de leitura na lista (leitura em voz alta desligada).')),
      h('div.acoes', btAddTts, btTestarVoz),
      statusTesteVoz),
    h('section.cartao.cfg-bloco', { 'aria-label': 'Ajustes de voz' },
      h('h2', 'Ajustes gerais'),
      h('label.rotulo', 'Idioma principal', selIdioma),
      h('div.n4t-linha', h('span', 'Pontuação automática'), interruptor('Pontuação automática', cfg.pontuacao, (v) => { cfg.pontuacao = v; }, { id: 'pontuacao' })),
      h('div.n4t-linha', h('span', 'Aprender nomes dos projetos e do time'), interruptor('Vocabulário', cfg.vocabulario, (v) => { cfg.vocabulario = v; }, { id: 'vocabulario' })),
      h('div.n4t-linha', h('span', 'Ler respostas novas automaticamente'), interruptor('Auto-ler respostas', cfg.auto_ler_respostas, (v) => { cfg.auto_ler_respostas = v; }, { id: 'auto-ler' })),
      h('label.rotulo', 'Atalho para falar', atalho)),
    h('section.cartao.cfg-bloco', { 'aria-label': 'Microfone' },
      h('h2', 'Microfone'),
      h('p.apoio', 'O teste fica só neste navegador e ajuda a conferir o nível de entrada.'),
      canvas,
      h('div.acoes', btMic)),
    h('div.acoes', btSalvar),
  ];
}

const PROVS_STT_FALLBACK = PROVS_STT_VOZ;
const PROVS_TTS_FALLBACK = PROVS_TTS_VOZ;
