// Testes unitários Onda 3 — Voz multi-provedor, fallback ordenado, AssemblyAI, narrador e CSP C-8.
// Rodar: node --test portal-testes/onda3-voz-fallback.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';
import { medirPacote, medirModulosLazy, auditar, ORCAMENTO_LAZY_KIB } from './medir.mjs';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const ATIVOS = join(WEB, 'ativos');

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const vozMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n4t-config-voz.js', import.meta.url));
const narrMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-narrador.js', import.meta.url));
test.after(() => desfazerDom());

const lerAtivo = (rel) => readFileSync(join(ATIVOS, rel), 'utf8');

function montarPainelTeste(dados) {
  const raiz = domMod.h('div');
  document.body.append(raiz);
  const painel = {
    aoMudar() {
      domMod.limpar(raiz, vozMod.montarPainelVozMulti(painel, dados));
    },
  };
  painel.aoMudar();
  return { painel, raiz };
}

function criarFakeSpeech() {
  const faladas = [];
  let canceladas = 0;
  class FakeUtterance {
    constructor(text) {
      this.text = text;
      this.lang = '';
      this.rate = 1;
      this.voice = null;
      this.onend = null;
      this.onerror = null;
    }
  }
  const speechSynthesis = {
    getVoices: () => [{ name: 'Voz Local', lang: 'pt-BR', localService: true }],
    cancel: () => { canceladas += 1; },
    speak: (utt) => {
      faladas.push(utt);
      if (typeof utt.onend === 'function') setTimeout(() => utt.onend(), 0);
    },
  };
  return { g: { speechSynthesis, SpeechSynthesisUtterance: FakeUtterance }, faladas, getCanceladas: () => canceladas };
}

function criarFakeAudioContext() {
  let iniciados = 0;
  class FakeAudioContext {
    constructor() {
      this.destination = {};
    }
    async decodeAudioData(buf) {
      return { byteLength: buf.byteLength };
    }
    createBufferSource() {
      const src = {
        buffer: null,
        playbackRate: { value: 1 },
        connect() {},
        onended: null,
        start() {
          iniciados += 1;
          if (typeof src.onended === 'function') setTimeout(() => src.onended(), 0);
        },
        stop() {},
      };
      return src;
    }
    close() {}
  }
  return { FakeAudioContext, getIniciados: () => iniciados };
}

describe('1. Ordenação ↑/↓, adicionar e remover métodos STT e TTS', () => {
  test('adicionar, reordenar (↑/↓) com rótulos 1º Principal / 2º Fallback e remover métodos STT e TTS', () => {
    const dados = {
      etag: 'v1',
      stt: { modo: 'local', provedor: 'local', modelo: '', modelo_local_disponivel: true },
      tts: { modo: 'navegador', provedor: 'navegador', modelo: '', voz: '', velocidade: 1 },
      idioma: 'pt-BR',
      pontuacao: true,
      vocabulario: true,
      atalho: 'Alt+D',
      auto_ler_respostas: false,
    };
    const { painel, raiz } = montarPainelTeste(dados);

    // Estado inicial: 1 STT (local) e 1 TTS (navegador)
    let sttCards = raiz.querySelectorAll('[data-voz-tipo="stt"]');
    let ttsCards = raiz.querySelectorAll('[data-voz-tipo="tts"]');
    assert.equal(sttCards.length, 1);
    assert.equal(ttsCards.length, 1);
    assert.match(sttCards[0].textContent, /1º Principal/);
    assert.match(ttsCards[0].textContent, /1º Principal/);

    // Adicionar 2º e 3º métodos STT
    raiz.querySelector('button[data-acao="stt-adicionar"]').dispatch('click');
    raiz.querySelector('button[data-acao="stt-adicionar"]').dispatch('click');
    sttCards = raiz.querySelectorAll('[data-voz-tipo="stt"]');
    assert.equal(sttCards.length, 3);
    assert.match(sttCards[0].textContent, /1º Principal/);
    assert.match(sttCards[1].textContent, /2º Fallback/);
    assert.match(sttCards[2].textContent, /3º Fallback/);

    // Editar provedor do 2º card e preencher chave antes de reordenar
    const selStt1 = raiz.querySelector('select[data-stt-idx="1"]');
    selStt1.value = 'groq';
    selStt1.dispatch('change');
    sttCards = raiz.querySelectorAll('[data-voz-tipo="stt"]');
    const segStt1 = sttCards[1].querySelector('input[type="password"]');
    assert.ok(segStt1);
    segStt1.value = 'gsk_teste_1234';

    // Subir o 2º método (groq) para 1º Principal via ↑
    sttCards[1].querySelector('button[data-acao="stt-subir"]').dispatch('click');
    sttCards = raiz.querySelectorAll('[data-voz-tipo="stt"]');
    assert.equal(painel.rascunho.stt.metodos[0].provedor, 'groq');
    assert.equal(painel.rascunho.stt.metodos[1].provedor, 'local');
    assert.equal(sttCards[0].querySelector('select').value, 'groq');
    // Chave digitada preservada após reordenação
    const segAposSubir = sttCards[0].querySelector('input[type="password"]');
    assert.equal(segAposSubir.value, 'gsk_teste_1234');

    // Descer o 1º método de volta via ↓
    sttCards[0].querySelector('button[data-acao="stt-descer"]').dispatch('click');
    assert.equal(painel.rascunho.stt.metodos[0].provedor, 'local');
    assert.equal(painel.rascunho.stt.metodos[1].provedor, 'groq');

    // Remover o 3º método STT
    sttCards = raiz.querySelectorAll('[data-voz-tipo="stt"]');
    sttCards[2].querySelector('button[data-acao="stt-remover"]').dispatch('click');
    assert.equal(raiz.querySelectorAll('[data-voz-tipo="stt"]').length, 2);

    // TTS: adicionar, reordenar e remover
    raiz.querySelector('button[data-acao="tts-adicionar"]').dispatch('click');
    ttsCards = raiz.querySelectorAll('[data-voz-tipo="tts"]');
    assert.equal(ttsCards.length, 2);
    assert.equal(painel.rascunho.tts.metodos[0].provedor, 'navegador');
    assert.equal(painel.rascunho.tts.metodos[1].provedor, 'elevenlabs');

    ttsCards[1].querySelector('button[data-acao="tts-subir"]').dispatch('click');
    assert.equal(painel.rascunho.tts.metodos[0].provedor, 'elevenlabs');
    assert.equal(painel.rascunho.tts.metodos[1].provedor, 'navegador');

    ttsCards = raiz.querySelectorAll('[data-voz-tipo="tts"]');
    ttsCards[1].querySelector('button[data-acao="tts-remover"]').dispatch('click');
    assert.equal(raiz.querySelectorAll('[data-voz-tipo="tts"]').length, 1);

    raiz.remove();
  });
});

describe('2. Link AssemblyAI e indicação de reaproveitamento de chave STT -> TTS', () => {
  test('exibe link seguro AssemblyAI com target="_blank" e rel="noopener noreferrer" (padrão e meta.url_convite)', () => {
    const dados = {
      etag: 'v2',
      stt: {
        metodos: [
          { id: 's1', ativo: true, provedor: 'assemblyai', modelo: 'best', chave_configurada: true, chave_sufixo: '…9988' },
          { id: 's2', ativo: true, provedor: 'elevenlabs', modelo: 'scribe_v1', chave_configurada: true, chave_sufixo: '…1122' },
        ],
      },
      tts: {
        metodos: [
          { id: 't1', ativo: true, provedor: 'elevenlabs', modelo: 'eleven_multilingual_v2', voz: 'Rachel', velocidade: 1.25 },
        ],
      },
      provedores_stt: [
        { id: 'local', nome: 'Modelo local' },
        { id: 'assemblyai', nome: 'AssemblyAI' },
        { id: 'elevenlabs', nome: 'ElevenLabs (Scribe)' },
        { id: 'openai', nome: 'OpenAI' },
        { id: 'groq', nome: 'Groq' },
        { id: 'deepgram', nome: 'Deepgram' },
        { id: 'gemini', nome: 'Gemini' },
      ],
      provedores_tts: [
        { id: 'elevenlabs', nome: 'ElevenLabs' },
        { id: 'openai', nome: 'OpenAI' },
        { id: 'gemini', nome: 'Gemini' },
        { id: 'navegador', nome: 'Navegador' },
      ],
    };

    const { raiz } = montarPainelTeste(dados);
    const linkAai = raiz.querySelector('a[data-voz-convite="assemblyai"]');
    assert.ok(linkAai, 'link de convite AssemblyAI exibido');
    assert.equal(linkAai.textContent, 'Criar conta / convite AssemblyAI');
    assert.equal(linkAai.getAttribute('href'), 'https://assemblyai.cello.so/b73f5cpgioa');
    assert.equal(linkAai.getAttribute('target'), '_blank');
    assert.equal(linkAai.getAttribute('rel'), 'noopener noreferrer');

    // Sufixo da chave e indicação de reaproveitamento da chave STT no card TTS
    const cardStt0 = raiz.querySelectorAll('[data-voz-tipo="stt"]')[0];
    assert.match(cardStt0.textContent, /…9988/);
    assert.ok(cardStt0.querySelector('button[data-acao="remover-chave-stt"]'));

    const cardTts0 = raiz.querySelectorAll('[data-voz-tipo="tts"]')[0];
    assert.match(cardTts0.textContent, /Reaproveita automaticamente a chave STT.*…1122/);
    raiz.remove();

    // meta.url_convite customizada válida sobrescreve a padrão; URL insegura é ignorada
    const dadosMeta = {
      etag: 'v3',
      stt: { modo: 'api', provedor: 'assemblyai' },
      tts: { modo: 'navegador', provedor: 'navegador' },
      provedores_stt: [
        { id: 'assemblyai', nome: 'AssemblyAI', url_convite: 'https://assemblyai.cello.so/custom123' },
      ],
    };
    const r2 = montarPainelTeste(dadosMeta);
    assert.equal(
      r2.raiz.querySelector('a[data-voz-convite="assemblyai"]').getAttribute('href'),
      'https://assemblyai.cello.so/custom123',
    );
    r2.raiz.remove();

    const dadosMetaRuim = {
      etag: 'v4',
      stt: { modo: 'api', provedor: 'assemblyai' },
      tts: { modo: 'navegador', provedor: 'navegador' },
      provedores_stt: [
        { id: 'assemblyai', nome: 'AssemblyAI', url_convite: 'javascript:alert(1)' },
      ],
    };
    const r3 = montarPainelTeste(dadosMetaRuim);
    assert.equal(
      r3.raiz.querySelector('a[data-voz-convite="assemblyai"]').getAttribute('href'),
      'https://assemblyai.cello.so/b73f5cpgioa',
    );
    r3.raiz.remove();
  });
});

describe('3. Montagem do payload PUT /api/v1/config/voz e compatibilidade legada', () => {
  test('espelha 1º método ativo nos campos legados e envia listas ordenadas `metodos` ao salvar', async () => {
    const envios = [];
    const fetchAntes = globalThis.fetch;
    globalThis.fetch = async (url, opts = {}) => {
      if (String(url).includes('/api/v1/config/voz') && String(opts.method).toUpperCase() === 'PUT') {
        envios.push(JSON.parse(opts.body));
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => ({ ok: true, etag: 'v11' }),
        };
      }
      throw new Error(`fetch inesperado: ${url}`);
    };

    try {
      const dados = {
        etag: 'v10',
        stt: {
          metodos: [
            { id: 's1', ativo: false, rotulo: 'Pausado', provedor: 'local', modelo: '' },
            { id: 's2', ativo: true, rotulo: 'Principal API', provedor: 'assemblyai', modelo: 'best', chave_configurada: true, chave_sufixo: '…4321' },
            { id: 's3', ativo: true, rotulo: 'Reserva', provedor: 'groq', modelo: 'whisper-large-v3-turbo' },
          ],
        },
        tts: {
          metodos: [
            { id: 't1', ativo: true, rotulo: 'Voz OpenAI', provedor: 'openai', modelo: 'gpt-4o-mini-tts', voz: 'alloy', velocidade: 1.5 },
            { id: 't2', ativo: true, provedor: 'navegador', modelo: '', voz: '', velocidade: 1 },
          ],
        },
        idioma: 'en-US',
        pontuacao: false,
        vocabulario: true,
        atalho: 'Ctrl+M',
        auto_ler_respostas: true,
      };

      const { raiz } = montarPainelTeste(dados);

      // Digitar chave no 3º método STT (groq) e no 1º método TTS (openai)
      const sttCard2 = raiz.querySelectorAll('[data-voz-tipo="stt"]')[2];
      sttCard2.querySelector('input[type="password"]').value = 'gsk_reserva_key';
      const ttsCard0 = raiz.querySelectorAll('[data-voz-tipo="tts"]')[0];
      ttsCard0.querySelector('input[type="password"]').value = 'sk_openai_tts';

      raiz.querySelector('button[data-acao="salvar-ditado"]').dispatch('click');
      await new Promise((r) => setTimeout(r, 20));

      assert.equal(envios.length, 1);
      const corpo = envios[0];
      assert.equal(corpo.etag_base, 'v10');
      assert.equal(corpo.idioma, 'en-US');
      assert.equal(corpo.pontuacao, false);
      assert.equal(corpo.vocabulario, true);
      assert.equal(corpo.atalho, 'Ctrl+M');
      assert.equal(corpo.auto_ler_respostas, true);

      // Espelho legado STT vem do 1º método ATIVO (índice 1: assemblyai)
      assert.equal(corpo.stt.modo, 'api');
      assert.equal(corpo.stt.provedor, 'assemblyai');
      assert.equal(corpo.stt.modelo, 'best');
      assert.equal(corpo.stt.metodos.length, 3);
      assert.deepEqual(
        corpo.stt.metodos.map((m) => [m.prioridade, m.ativo, m.provedor]),
        [[1, false, 'local'], [2, true, 'assemblyai'], [3, true, 'groq']],
      );
      assert.equal(corpo.stt.metodos[2].nova_chave, 'gsk_reserva_key');

      // Espelho legado TTS vem do 1º método ATIVO (índice 0: openai)
      assert.equal(corpo.tts.modo, 'api');
      assert.equal(corpo.tts.provedor, 'openai');
      assert.equal(corpo.tts.modelo, 'gpt-4o-mini-tts');
      assert.equal(corpo.tts.voz, 'alloy');
      assert.equal(corpo.tts.velocidade, 1.5);
      assert.equal(corpo.tts.nova_chave, 'sk_openai_tts');
      assert.equal(corpo.tts.metodos.length, 2);
      assert.equal(corpo.tts.metodos[0].nova_chave, 'sk_openai_tts');

      raiz.remove();
    } finally {
      globalThis.fetch = fetchAntes;
    }
  });

  test('quando todos os métodos TTS estão desativados, espelho legado envia modo="desligado"', () => {
    const corpo = vozMod.montarCorpoSalvarVoz({
      stt: { metodos: [{ ativo: true, provedor: 'local', modelo: '' }] },
      tts: { metodos: [{ ativo: false, provedor: 'elevenlabs', modelo: '', voz: '', velocidade: 1 }] },
      idioma: 'pt-BR',
      pontuacao: true,
      vocabulario: true,
      atalho: 'Alt+D',
      auto_ler_respostas: false,
    }, { etag: 'v12' });

    assert.equal(corpo.tts.modo, 'desligado');
    assert.equal(corpo.stt.modo, 'local');
  });
});

describe('4. Narrador: headers X-Voz-Provedor / X-Voz-Fallback, botão Testar voz e fallback gracioso', () => {
  test('botão Testar voz informa provedor e fallback vindos de X-Voz-Provedor e X-Voz-Fallback', async () => {
    const fetchAntes = globalThis.fetch;
    const acAntes = globalThis.AudioContext;
    const fakeAc = criarFakeAudioContext();
    globalThis.AudioContext = fakeAc.FakeAudioContext;
    globalThis.fetch = async (url) => {
      assert.match(String(url), /\/api\/v1\/voz\/falar$/);
      const hdrs = new Map([
        ['content-type', 'audio/mpeg'],
        ['x-voz-provedor', 'openai'],
        ['x-voz-fallback', '1'],
      ]);
      return {
        ok: true,
        status: 200,
        headers: { get: (k) => hdrs.get(String(k).toLowerCase()) || null },
        arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer,
      };
    };

    try {
      const { raiz } = montarPainelTeste({
        etag: 'v15',
        stt: { modo: 'local', provedor: 'local' },
        tts: { modo: 'api', provedor: 'elevenlabs', velocidade: 1 },
      });

      raiz.querySelector('button[data-acao="testar-voz"]').dispatch('click');
      await new Promise((r) => setTimeout(r, 25));

      assert.equal(fakeAc.getIniciados(), 1);
      const status = raiz.querySelector('[data-teste-voz-status="1"]');
      assert.equal(status.hidden, false);
      assert.equal(status.getAttribute('data-fallback'), '1');
      assert.match(status.textContent, /openai/i);
      assert.match(status.textContent, /fallback/i);
      raiz.remove();
    } finally {
      globalThis.fetch = fetchAntes;
      globalThis.AudioContext = acAntes;
      narrMod.pararNarrador();
    }
  });

  test('tocarViaApiOuNavegador faz fallback gracioso para speechSynthesis em erro de rede, 500, 502 e 409 (não desligado)', async () => {
    const cenarios = [
      { nome: 'rede', fn: async () => { throw new Error('Failed to fetch'); } },
      { nome: 'HTTP 500', fn: async () => ({ ok: false, status: 500, headers: { get: () => 'application/json' }, json: async () => ({ erro: { codigo: 'interno', mensagem: 'Erro 500' } }) }) },
      { nome: 'HTTP 502', fn: async () => ({ ok: false, status: 502, headers: { get: () => 'application/json' }, json: async () => ({ erro: { codigo: 'voz.provedor_falhou', mensagem: 'Bad gateway' } }) }) },
      { nome: 'HTTP 409 voz.chave_ausente', fn: async () => ({ ok: false, status: 409, headers: { get: () => 'application/json' }, json: async () => ({ erro: { codigo: 'voz.chave_ausente', mensagem: 'Sem chave' } }) }) },
    ];

    for (const cen of cenarios) {
      const fakeSpeech = criarFakeSpeech();
      let fins = 0;
      let erros = 0;
      const res = await narrMod.tocarViaApiOuNavegador(`Teste ${cen.nome}`, {
        velocidade: 1.25,
        g: { ...fakeSpeech.g, fetch: cen.fn },
        aoFim: () => { fins += 1; },
        aoErro: () => { erros += 1; },
      });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(fakeSpeech.faladas.length, 1, `${cen.nome}: speechSynthesis acionado`);
      assert.equal(fakeSpeech.faladas[0].text, `Teste ${cen.nome}`);
      assert.equal(res.modo, 'navegador');
      assert.equal(res.fallback, true);
      assert.equal(erros, 0, `${cen.nome}: não trava com aoErro`);
      assert.equal(fins, 1, `${cen.nome}: dispara aoFim após falar`);
    }
  });

  test('tocarViaApiOuNavegador NÃO faz fallback em 409 voz.tts_desligado', async () => {
    const fakeSpeech = criarFakeSpeech();
    let msgErro = '';
    const res = await narrMod.tocarViaApiOuNavegador('Não deve falar', {
      g: {
        ...fakeSpeech.g,
        fetch: async () => ({
          ok: false,
          status: 409,
          headers: { get: () => 'application/json' },
          json: async () => ({ erro: { codigo: 'voz.tts_desligado', mensagem: 'TTS desligado' } }),
        }),
      },
      aoErro: (m) => { msgErro = m; },
    });
    assert.equal(fakeSpeech.faladas.length, 0);
    assert.equal(res.modo, 'desligado');
    assert.equal(msgErro, 'TTS desligado');
  });
});

describe('5. CSP C-8, auditoria estática e orçamento <= 60 KiB', () => {
  test('arquivos novos/editados não usam .style.*, innerHTML, outerHTML, eval, new Function e respeitam teto lazy', () => {
    for (const rel of ['js/lazy/n4t-config-voz.js', 'js/lazy/n3a-narrador.js']) {
      const src = lerAtivo(rel);
      assert.doesNotMatch(src, /\.\s*style\b(?!\s*Sheet)/, `${rel}: sem .style`);
      assert.doesNotMatch(src, /\binnerHTML\b/, `${rel}: sem innerHTML`);
      assert.doesNotMatch(src, /\bouterHTML\b/, `${rel}: sem outerHTML`);
      assert.doesNotMatch(src, /\binsertAdjacentHTML\b/, `${rel}: sem insertAdjacentHTML`);
      assert.doesNotMatch(src, /(^|[^.\w$])eval\s*\(/, `${rel}: sem eval`);
      assert.doesNotMatch(src, /\bnew\s+Function\s*\(/, `${rel}: sem new Function`);
    }

    const aud = auditar(WEB);
    assert.deepEqual(aud.violacoes, [], `violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);

    const pacote = medirPacote(WEB);
    assert.equal(pacote.dentro, true, `pacote inicial dentro de 150 KiB (${pacote.gzipKiB.toFixed(2)} KiB)`);

    const lazy = medirModulosLazy(WEB);
    assert.equal(lazy.dentro, true, 'todos os módulos lazy <= 60 KiB');
    const modVoz = lazy.arquivos.find((a) => a.arquivo === 'ativos/js/lazy/n4t-config-voz.js');
    assert.ok(modVoz, 'n4t-config-voz.js medido como lazy');
    assert.ok(modVoz.bruto <= ORCAMENTO_LAZY_KIB * 1024, `bruto <= 60 KiB (${modVoz.bruto} B)`);
    assert.ok(modVoz.gzip <= ORCAMENTO_LAZY_KIB * 1024, `gzip <= 60 KiB (${modVoz.gzip} B)`);
  });
});

describe('6. N-F02, N-F03 e N-F04: config de voz, pausa AudioContext, auto_ler_respostas, chave_herdada_stt e id', () => {
  test('N-F02: garantirConfigVoz busca quando logado, narra via API sem speechSynthesis, suspende/retoma ctx, bloqueia desligado e atualiza via invalCacheVoz', async () => {
    const { estado, limparEstado } = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    const { Conversa } = await import(new URL('../crates/servico/web/ativos/js/conversa.js', import.meta.url));
    const fetchAntes = globalThis.fetch;
    const acAntes = globalThis.AudioContext;
    let suspensos = 0;
    let retomados = 0;
    let audioIniciado = 0;
    let falarCorpos = [];
    let getVozChamadas = 0;

    class FakeCtx {
      constructor() { this.destination = {}; }
      async decodeAudioData(b) { return { b }; }
      createBufferSource() {
        return {
          buffer: null,
          playbackRate: { value: 1 },
          connect() {},
          onended: null,
          start() { audioIniciado += 1; },
          stop() {},
        };
      }
      async suspend() { suspensos += 1; }
      async resume() { retomados += 1; }
      close() {}
    }

    globalThis.AudioContext = FakeCtx;
    globalThis.fetch = async (url, opts = {}) => {
      const u = String(url);
      if (u.endsWith('/api/v1/config/voz') && (!opts.method || opts.method === 'GET')) {
        getVozChamadas += 1;
        return new Response(JSON.stringify({
          ok: true,
          tts: { modo: 'api', provedor: 'openai', voz: 'nova', velocidade: 1.25 },
          auto_ler_respostas: false,
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (u.endsWith('/api/v1/voz/falar')) {
        falarCorpos.push(JSON.parse(opts.body));
        return {
          ok: true,
          status: 200,
          headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? 'audio/mpeg' : 'openai') },
          arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer,
        };
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    };

    try {
      limparEstado();
      narrMod.invalCacheVoz();
      // Deslogado não chama /api/v1/config/voz
      assert.equal(await narrMod.garantirConfigVoz(), null);
      assert.equal(getVozChamadas, 0);

      // Logado carrega e cacheia
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-nf02', raiz, {});
      const turno = document.createElement('div');
      turno.className = 'turno-agente';
      const corpo = document.createElement('div');
      corpo.className = 'turno-corpo';
      const prosa = document.createElement('div');
      prosa.className = 'prosa';
      prosa.append(domMod.h('p', 'Teste de leitura pela API.'));
      corpo.append(prosa);
      turno.append(corpo);
      c.lt.append(turno);

      narrMod.ligarNarrador(c, { fetch: globalThis.fetch, AudioContext: FakeCtx });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(getVozChamadas, 1);

      // Clique no turno funciona mesmo sem speechSynthesis
      turno.querySelector('button[data-acao="narrar-turno"]').dispatch('click');
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(audioIniciado, 1);
      assert.equal(falarCorpos[0].voz, 'nova');
      assert.equal(falarCorpos[0].velocidade, 1.25);

      // alternarPausa suspende e retoma AudioContext
      c.n3aNarrador.btPausar.dispatch('click');
      assert.equal(suspensos, 1);
      c.n3aNarrador.btPausar.dispatch('click');
      assert.equal(retomados, 1);
      narrMod.pararNarrador();

      // invalCacheVoz({ tts: { modo: 'desligado' } }) bloqueia leitura sem fetch novo
      narrMod.invalCacheVoz({ tts: { modo: 'desligado', velocidade: 1, voz: '' }, auto_ler_respostas: false });
      const avisos = document.createElement('div');
      avisos.id = 'avisos';
      document.body.append(avisos);
      const okDesligado = narrMod.iniciarLeitura(c.n3aNarrador, [{ texto: 'Oi' }], { fetch: globalThis.fetch });
      assert.equal(okDesligado, false);
      assert.match(avisos.textContent, /desligada/i);
      avisos.remove();
      c.fechar();
      raiz.remove();
    } finally {
      narrMod.pararNarrador();
      narrMod.invalCacheVoz();
      limparEstado();
      globalThis.fetch = fetchAntes;
      globalThis.AudioContext = acAntes;
    }
  });

  test('N-F03: auto_ler_respostas lê apenas turno novo concluído com divisor-turno quando vista visível e sem leitura manual', async () => {
    const { estado, limparEstado } = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    const { Conversa } = await import(new URL('../crates/servico/web/ativos/js/conversa.js', import.meta.url));
    const moAntes = globalThis.MutationObserver;
    let obsCb = null;
    class FakeMO {
      constructor(cb) { obsCb = cb; }
      observe() {}
      disconnect() {}
    }
    globalThis.MutationObserver = FakeMO;
    const fakeSpeech = criarFakeSpeech();

    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
      narrMod.invalCacheVoz({ tts: { modo: 'navegador', velocidade: 1, voz: '' }, auto_ler_respostas: true });

      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-nf03', raiz, {});

      // Turno já carregado na abertura NÃO deve ser lido automaticamente
      const turnoAntigo = domMod.h('div.turno-agente', domMod.h('div.turno-corpo', domMod.h('div.prosa', domMod.h('p', 'Turno antigo.'))));
      c.lt.append(turnoAntigo);

      narrMod.ligarNarrador(c, fakeSpeech.g);

      // Novo turno ainda ativo (com .prosa.ativa) + divisor -> não lê
      const turnoAtivo = domMod.h('div.turno-agente', domMod.h('div.turno-corpo', domMod.h('div.prosa.ativa', domMod.h('p', 'Ainda escrevendo.'))));
      const div1 = domMod.h('div.divisor-turno', 'Fim');
      c.lt.append(turnoAtivo, div1);
      obsCb([]);
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(fakeSpeech.faladas.length, 0, 'não auto-lê turno ainda com .prosa.ativa');

      // Novo turno concluído (sem .prosa.ativa) + divisor -> lê automaticamente
      const turnoNovo = domMod.h('div.turno-agente', domMod.h('div.turno-corpo', domMod.h('div.prosa', domMod.h('p', 'Resposta nova concluída.'))));
      const div2 = domMod.h('div.divisor-turno', 'Fim');
      c.lt.append(turnoNovo, div2);
      obsCb([]);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(fakeSpeech.faladas.length, 1);
      assert.equal(fakeSpeech.faladas[0].text, 'Resposta nova concluída.');

      c.fechar();
      raiz.remove();
    } finally {
      narrMod.pararNarrador();
      narrMod.invalCacheVoz();
      limparEstado();
      globalThis.MutationObserver = moAntes;
    }
  });

  test('N-F04: montarCorpoSalvarVoz sempre envia id e UI distingue chave_herdada_stt permitindo desligar herança', async () => {
    const { PainelDitado } = await import(new URL('../crates/servico/web/ativos/js/lazy/n4t-config-a.js', import.meta.url));
    const { estado, limparEstado } = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));

    // 1. montarCorpoSalvarVoz sempre preenche `id` (fallback para `_uid`)
    const corpo = vozMod.montarCorpoSalvarVoz({
      stt: { metodos: [{ _uid: 'stt-7', id: '', ativo: true, provedor: 'local', modelo: '' }] },
      tts: { metodos: [{ _uid: 'tts-9', id: '', ativo: true, provedor: 'openai', modelo: '', voz: '', velocidade: 1, remover_chave: true }] },
    }, { etag: 'v20' });
    assert.equal(corpo.stt.metodos[0].id, 'stt-7');
    assert.equal(corpo.tts.metodos[0].id, 'tts-9');
    assert.equal(corpo.tts.remover_chave, true);

    // 2. Painel multi-provedor distingue chave_herdada_stt
    const dadosHerdada = {
      etag: 'v21',
      stt: { metodos: [{ id: 's1', ativo: true, provedor: 'openai', chave_configurada: true, chave_sufixo: '…9999' }] },
      tts: { metodos: [{ id: 't1', ativo: true, provedor: 'openai', chave_configurada: true, chave_sufixo: '…9999', chave_herdada_stt: true }] },
    };
    const { painel, raiz } = montarPainelTeste(dadosHerdada);
    const cardTts = raiz.querySelector('[data-voz-tipo="tts"]');
    assert.match(cardTts.textContent, /Chave herdada do STT:.*…9999/);
    const btDesligar = cardTts.querySelector('button[data-acao="remover-chave-tts"]');
    assert.equal(btDesligar.textContent, 'Desligar herança');
    btDesligar.dispatch('click');
    assert.equal(painel.rascunho.tts.metodos[0].remover_chave, true);
    assert.match(raiz.querySelector('[data-voz-tipo="tts"]').textContent, /herança da chave STT será desligada ao salvar/i);
    raiz.remove();

    // 3. Fallback legado em n4t-config-a.js também distingue chave_herdada_stt
    const fetchAntes = globalThis.fetch;
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
      globalThis.fetch = async () => new Response(JSON.stringify({
        ok: true,
        etag: 'v22',
        stt: { modo: 'api', provedor: 'openai', modelo: '', chave_configurada: true, chave_sufixo: '…1234' },
        tts: { modo: 'api', provedor: 'openai', modelo: '', voz: '', velocidade: 1, chave_configurada: true, chave_sufixo: '…1234', chave_herdada_stt: true },
      }), { status: 200, headers: { 'content-type': 'application/json' } });

      const rLeg = domMod.h('div');
      document.body.append(rLeg);
      const pd = new PainelDitado({ aoMudar() { domMod.limpar(rLeg, pd.render()); } });
      pd.aoMudar();
      await new Promise((r) => setTimeout(r, 25));
      pd.aoMudar();
      assert.match(rLeg.textContent, /Chave herdada do STT:.*…1234/);
      rLeg.querySelector('button[data-acao="remover-chave-tts"]').dispatch('click');
      assert.match(rLeg.textContent, /herança da chave STT será desligada ao salvar/i);
      pd.zerar();
      rLeg.remove();
    } finally {
      limparEstado();
      globalThis.fetch = fetchAntes;
    }
  });
});

describe('7. Nós do CorpPane (máquina / GPU local) para ouvir áudios (STT) e narrar (TTS)', () => {
  test('exibe seção de nós conectados com GPU/CPU, aplica atalhos 1º Principal e envia no_id sem chave', () => {
    const dados = {
      etag: 'v30',
      stt: {
        metodos: [
          { id: 's1', ativo: true, provedor: 'assemblyai', modelo: 'best', chave_configurada: true, chave_sufixo: '…5615' },
        ],
      },
      tts: {
        metodos: [
          { id: 't1', ativo: true, provedor: 'elevenlabs', modelo: 'eleven_flash_v2_5', voz: 'Rachel', velocidade: 1, chave_configurada: true, chave_sufixo: '…9988' },
          { id: 't2', ativo: true, provedor: 'navegador', velocidade: 1 },
        ],
      },
      nos_disponiveis: [
        {
          no_id: 'no-nb4070',
          nome: 'nb-4070',
          maquina: 'nb-4070',
          conectado: true,
          sistema: 'linux',
          cpus: 6,
          ram_total_gb: 33.1,
          ram_livre_gb: 31.3,
          gpu: 'NVIDIA GeForce RTX 4070 Laptop GPU',
          suporta_voz: true,
          voz_stt_pronto: true,
          voz_tts_pronto: true,
          motor_stt: 'speaches',
          motor_tts: 'speaches',
        },
        {
          no_id: 'no-pcwin',
          nome: 'pc-principal-win',
          maquina: 'pc-principal-win',
          conectado: false,
          cpus: 32,
          ram_total_gb: 16.8,
          suporta_voz: false,
          voz_stt_pronto: false,
          voz_tts_pronto: false,
        },
      ],
    };

    const { painel, raiz } = montarPainelTeste(dados);

    // Seção de nós visível com GPU e status de STT/TTS
    const secNos = raiz.querySelector('[data-voz-nos="1"]');
    assert.ok(secNos, 'seção de processamento nos nós do CorpPane presente');
    assert.match(secNos.textContent, /nb-4070/);
    assert.match(secNos.textContent, /RTX 4070/);
    assert.match(secNos.textContent, /Ouvir \(STT\): Pronto \(speaches\)/);
    assert.match(secNos.textContent, /Narrar \(TTS\): Pronto \(speaches\)/);
    assert.match(secNos.textContent, /pc-principal-win/);

    // Atalho "Usar para ouvir" coloca nb-4070 como 1º Principal mantendo AssemblyAI como 2º Fallback
    const cardNb = raiz.querySelector('[data-voz-no-card="no-nb4070"]');
    assert.ok(cardNb, 'card do nó nb-4070 presente');
    const btSttNo = cardNb.querySelector('button[data-acao="no-usar-stt"]');
    assert.ok(btSttNo);
    btSttNo.dispatch('click');
    assert.equal(painel.rascunho.stt.metodos.length, 2);
    assert.equal(painel.rascunho.stt.metodos[0].provedor, 'no_corppane');
    assert.equal(painel.rascunho.stt.metodos[0].no_id, 'no-nb4070');
    assert.equal(painel.rascunho.stt.metodos[1].provedor, 'assemblyai');

    // Card no_corppane mostra seletor de máquina/nó e NÃO exige campo de chave de API
    const cardStt0 = raiz.querySelectorAll('[data-voz-tipo="stt"]')[0];
    assert.ok(cardStt0.querySelector('select[data-stt-no="0"]'));
    assert.equal(cardStt0.querySelector('input[type="password"]'), null);

    // Atalho "Usar para narrar" coloca nb-4070 como 1º Principal mantendo ElevenLabs + Navegador como fallbacks
    const cardNb2 = raiz.querySelector('[data-voz-no-card="no-nb4070"]');
    const btTtsNo = cardNb2.querySelector('button[data-acao="no-usar-tts"]');
    assert.ok(btTtsNo);
    btTtsNo.dispatch('click');
    assert.equal(painel.rascunho.tts.metodos.length, 3);
    assert.equal(painel.rascunho.tts.metodos[0].provedor, 'no_corppane');
    assert.equal(painel.rascunho.tts.metodos[0].no_id, 'no-nb4070');
    assert.equal(painel.rascunho.tts.metodos[1].provedor, 'elevenlabs');
    assert.equal(painel.rascunho.tts.metodos[2].provedor, 'navegador');

    const cardTts0 = raiz.querySelectorAll('[data-voz-tipo="tts"]')[0];
    assert.ok(cardTts0.querySelector('select[data-tts-no="0"]'));
    assert.equal(cardTts0.querySelector('input[type="password"]'), null);

    // Payload de PUT envia no_id, modo='api' (para passar pelo servidor até o nó) e zero nova_chave
    const corpo = vozMod.montarCorpoSalvarVoz(painel.rascunho, { etag: 'v30' });
    assert.equal(corpo.stt.modo, 'api');
    assert.equal(corpo.stt.provedor, 'no_corppane');
    assert.equal(corpo.stt.no_id, 'no-nb4070');
    assert.equal(corpo.stt.metodos[0].no_id, 'no-nb4070');
    assert.equal(corpo.stt.metodos[0].nova_chave, undefined);

    assert.equal(corpo.tts.modo, 'api');
    assert.equal(corpo.tts.provedor, 'no_corppane');
    assert.equal(corpo.tts.no_id, 'no-nb4070');
    assert.equal(corpo.tts.metodos[0].no_id, 'no-nb4070');
    assert.equal(corpo.tts.metodos[0].nova_chave, undefined);

    raiz.remove();
  });
});
