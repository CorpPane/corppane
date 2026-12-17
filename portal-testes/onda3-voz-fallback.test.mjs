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
