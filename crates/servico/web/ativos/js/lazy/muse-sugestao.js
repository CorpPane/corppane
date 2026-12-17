// Detecção automática de uso da Meta Muse AI + sugestão e criação em 1 clique do agente dedicado @muse.
// Carregado exclusivamente sob demanda (lazy/ — 0 bytes na Faixa 1, C-33).
// CSP estrita / Trusted Types: construção apenas com h(), botao() e textContent (zero .style / HTML cru).

import { h, botao, icone } from '../dom.js';
import { chamar, novaChave } from '../api.js';
import { ouvir } from '../estado.js';
import { txt } from '../util.js';

export const CHAVE_DISPENSAR_MUSE = 'portal.muse_sugestao_dispensada';

const RE_HOST_MUSE = /^https:\/\/(?:[a-z0-9-]+\.)*muse\.ai(?:[/:?#]|$)/i;
const RE_MENCAO_MUSE = /(?:^|[\s(,.:;!?])@?muse(?:\.ai)?(?=$|[\s),.:;!?])/i;

/** Carrega o CSS base N3-B (.n3b-faixa) sob demanda caso a tela atual ainda não o tenha montado. */
export function garantirCssSugestaoMuse() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-n3b-base')) return;
  const link = document.createElement('link');
  link.id = 'css-n3b-base';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/n3b-base.css', import.meta.url).href;
  document.head.append(link);
}

/** Verifica se a URL pertence ao domínio oficial https://muse.ai/* (ou subdomínio HTTPS). */
export function ehUrlMuse(url) {
  return RE_HOST_MUSE.test(String(url || '').trim());
}

/** Verifica se o texto digitado no chat menciona explicitamente `muse`, `@muse` ou `muse.ai`. */
export function textoMencionaMuse(texto) {
  return RE_MENCAO_MUSE.test(String(texto || ''));
}

/** Verifica se já existe um agente/funcionário @muse ativo na lista informada. */
export function temAgenteMuse(lista) {
  if (!Array.isArray(lista)) return false;
  return lista.some((f) => {
    if (!f || f.ativo === false) return false;
    const slug = txt(f.slug || f.identificador || f.id).replace(/^@/, '').toLowerCase();
    return slug === 'muse';
  });
}

/** Verifica se o objeto de sessão da extensão Chrome indica uso da Meta Muse AI. */
export function sessaoDetectaMuse(sessao) {
  if (!sessao || typeof sessao !== 'object') return false;
  return Boolean(sessao.muse_detectado === true || ehUrlMuse(sessao.aba_ativa_url));
}

let dispensadoNaSessao = false;
ouvir('estado-limpo', () => { dispensadoNaSessao = false; });

export function sugestaoMuseDispensada(storage = null) {
  if (storage && typeof storage.getItem === 'function') {
    try {
      return storage.getItem(CHAVE_DISPENSAR_MUSE) === '1';
    } catch {
      return false;
    }
  }
  return dispensadoNaSessao;
}

export function dispensarSugestaoMuse(storage = null) {
  if (storage && typeof storage.setItem === 'function') {
    try {
      storage.setItem(CHAVE_DISPENSAR_MUSE, '1');
      return true;
    } catch {
      return false;
    }
  }
  dispensadoNaSessao = true;
  return true;
}

/**
 * Decide se o banner de criação 1-clique do agente `@muse` deve aparecer.
 * Regras: nunca aparece se `@muse` já existe, se foi dispensado ou se o usuário não pode criar.
 * Aparece quando a extensão detectou Muse AI (`museDetectado`) OU quando o texto do chat
 * menciona Muse com o Chrome conectado (`mencaoNoTexto && chromeConectado`).
 */
export function deveSugerirAgenteMuse({
  museDetectado = false,
  mencaoNoTexto = false,
  chromeConectado = false,
  temMuse = false,
  dispensado = false,
  podeCriar = true,
} = {}) {
  if (temMuse || dispensado || !podeCriar) return false;
  return Boolean(museDetectado || (mencaoNoTexto && chromeConectado));
}

/**
 * Consulta silenciosa de disponibilidade da extensão Chrome + sinal `muse_detectado`.
 * Nunca propaga exceção para não bloquear a renderização de Caixa/Equipe.
 */
export async function consultarDisponibilidadeMuse({ chamarFn = chamar, sinal = undefined } = {}) {
  try {
    const r = await chamarFn('/api/v1/conexoes/navegadores/extensao/disponibilidade', sinal ? { sinal } : {});
    const dados = r && r.dados ? r.dados : {};
    const sessao = dados.sessao && typeof dados.sessao === 'object' ? dados.sessao : null;
    return {
      ok: Boolean(dados.ok),
      disponivel: Boolean(dados.disponivel),
      museDetectado: Boolean(sessao && sessao.muse_detectado === true),
      sessao,
      erro: false,
    };
  } catch (e) {
    if (e && e.name === 'AbortError') throw e;
    return { ok: false, disponivel: false, museDetectado: false, sessao: null, erro: true };
  }
}

/**
 * Cria (ou retorna idempotente) o agente dedicado `@muse` pelo endpoint oficial da Equipe.
 */
export async function criarAgenteMuse({
  chamarFn = chamar,
  novaChaveFn = novaChave,
  chave = '',
} = {}) {
  const idempotencia = chave || novaChaveFn();
  const r = await chamarFn('/api/v1/equipe/funcionarios', {
    metodo: 'POST',
    corpo: { modelo_agente: 'muse' },
    chave: idempotencia,
  });
  const dados = (r && r.dados) || {};
  return {
    ok: Boolean(dados.ok !== false),
    criado: dados.criado !== false,
    funcionario: dados.funcionario || null,
    status: r ? r.status : 201,
  };
}

/**
 * Monta o banner de sugestão 1-clique do agente dedicado `@muse`.
 */
export function renderBannerSugestaoMuse({
  contexto = 'equipe',
  porMencao = false,
  aoCriar,
  aoDispensar,
} = {}) {
  garantirCssSugestaoMuse();
  const texto = porMencao
    ? 'Chrome conectado — crie o agente dedicado @muse para mandar tarefas do chat direto para a Meta Muse AI.'
    : 'Meta Muse AI detectada no Chrome — crie o agente dedicado @muse para mandar tarefas pelo chat, acompanhar a cota semanal e gerenciar aprovações com segurança.';

  let criando = false;
  let chaveAtual = novaChave();

  const btCriar = botao('Criar agente @muse', {
    classe: 'primario pequeno',
    'data-acao': 'criar-agente-muse',
  }, async () => {
    if (criando || typeof aoCriar !== 'function') return;
    criando = true;
    btCriar.disabled = true;
    btCriar.setAttribute('aria-busy', 'true');
    try {
      await aoCriar({
        chave: chaveAtual,
        renovarChave: () => { chaveAtual = novaChave(); },
      });
    } finally {
      criando = false;
      btCriar.disabled = false;
      btCriar.removeAttribute('aria-busy');
    }
  });

  const btDispensar = botao('Agora não', {
    classe: 'fantasma pequeno',
    'data-acao': 'dispensar-sugestao-muse',
  }, () => {
    dispensarSugestaoMuse();
    if (typeof aoDispensar === 'function') aoDispensar();
  });

  return h('div.n3b-faixa.vez.muse-sugestao-faixa', {
    role: 'region',
    'aria-label': 'Sugestão de agente dedicado Meta Muse AI',
    'data-sugestao-muse': '1',
    'data-contexto': contexto,
  },
    icone('globo'),
    h('span', texto),
    h('div.acoes', btCriar, btDispensar),
  );
}
