// P1 · Tamanho do texto do chat em 4 níveis no #menu-pessoa (0 B na Faixa 1).
// Salvo por aparelho em `portal.aparencia` (campo `textoChat`) via estado.js, aplicado no <html>
// como `data-texto-chat="pp|p|m|g"` (regras em css/lazy/config.css via scripts/gerar-aparencia.mjs).
// CSP C-8 / Trusted Types: só h() e atributos; zero estilo inline e zero localStorage direto.

import { h, botao } from '../dom.js';
import { lerPref, salvarPref, removerPref, validarLista } from '../estado.js';

export const NIVEIS_TEXTO_CHAT = Object.freeze([
  ['pp', 'P', 'Pequeno'],
  ['p', 'M', 'Médio'],
  ['m', 'G', 'Grande'],
  ['g', 'GG', 'Muito grande'],
]);
export const TEXTO_CHAT_PADRAO = 'p';
const IDS_VALIDOS = NIVEIS_TEXTO_CHAT.map(([id]) => id);
const VERSAO_AP = 2;

export function normalizarTextoChat(valor) {
  return validarLista(valor, IDS_VALIDOS, TEXTO_CHAT_PADRAO);
}

function lerObjetoAparencia() {
  try {
    const bruto = lerPref('portal.aparencia');
    if (!bruto) return null;
    const obj = JSON.parse(bruto);
    return obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : null;
  } catch {
    return null;
  }
}

/** Lê o nível salvo em `portal.aparencia.textoChat` (`pp|p|m|g`), ou `p` (Médio) por padrão. */
export function lerTextoChat() {
  const obj = lerObjetoAparencia();
  return obj && typeof obj.textoChat === 'string' ? normalizarTextoChat(obj.textoChat) : TEXTO_CHAT_PADRAO;
}

/** True se o aparelho gravou explicitamente um nível de texto do chat. */
export function temTextoChatSalvo() {
  const obj = lerObjetoAparencia();
  return Boolean(obj && typeof obj.textoChat === 'string' && IDS_VALIDOS.includes(obj.textoChat));
}

function gravarTextoChat(nivel) {
  const atual = lerObjetoAparencia() || {};
  const prox = { ...atual };
  if (nivel === TEXTO_CHAT_PADRAO) delete prox.textoChat;
  else prox.textoChat = nivel;
  const temOutros = ['paleta', 'matiz', 'cantos', 'texto'].some((k) => prox[k] !== undefined);
  if (!prox.textoChat && !temOutros) {
    removerPref('portal.aparencia');
    return;
  }
  if (!prox.v) prox.v = VERSAO_AP;
  salvarPref('portal.aparencia', JSON.stringify(prox));
}

function sincronizarBotoes(nivel, raiz = typeof document !== 'undefined' ? document : null) {
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return;
  for (const bt of raiz.querySelectorAll('[data-texto-chat-op]')) {
    bt.setAttribute('aria-pressed', bt.getAttribute('data-texto-chat-op') === nivel ? 'true' : 'false');
  }
}

/** Aplica `data-texto-chat` no <html> e opcionalmente persiste em `portal.aparencia`. */
export function aplicarTextoChat(valor, { salvar = false, doc = typeof document !== 'undefined' ? document : null } = {}) {
  const nivel = normalizarTextoChat(valor);
  if (salvar) gravarTextoChat(nivel);
  if (doc && doc.documentElement) {
    if (nivel === TEXTO_CHAT_PADRAO && !salvar && !temTextoChatSalvo()) {
      doc.documentElement.removeAttribute('data-texto-chat');
    } else {
      doc.documentElement.setAttribute('data-texto-chat', nivel);
    }
  }
  sincronizarBotoes(nivel, doc);
  return nivel;
}

/** Injeta os 4 botões (P | M | G | GG) no `#menu-pessoa`, abaixo de `.menu-tema`. Idempotente. */
export function injetarControleMenuPessoa(menu = typeof document !== 'undefined' ? document.getElementById('menu-pessoa') : null) {
  if (!menu) return null;
  const ja = menu.querySelector('.menu-texto-chat-wrap');
  const atual = lerTextoChat();
  if (ja) {
    sincronizarBotoes(atual, menu);
    return ja;
  }
  const grupo = h('div.menu-texto-chat', { role: 'group', 'aria-label': 'Tamanho do texto do chat' },
    NIVEIS_TEXTO_CHAT.map(([id, rot, nome]) => botao(rot, {
      classe: 'fantasma pequeno',
      'data-texto-chat-op': id,
      'aria-pressed': atual === id ? 'true' : 'false',
      rotuloAria: `Texto do chat: ${nome}`,
      title: `Texto do chat: ${nome}`,
    }, () => aplicarTextoChat(id, { salvar: true }))),
  );
  const wrap = h('div.menu-texto-chat-wrap',
    h('div.menu-texto-chat-rot', 'Texto do chat'),
    grupo,
  );
  const tema = menu.querySelector('.menu-tema');
  if (tema && typeof tema.after === 'function') tema.after(wrap);
  else {
    const conta = menu.querySelector('#bt-conta-menu');
    if (conta && conta.parentNode === menu) menu.insertBefore(wrap, conta);
    else menu.append(wrap);
  }
  return wrap;
}

/** Boot lazy: aplica preferência salva no <html> e injeta os controles no `#menu-pessoa`. */
export function iniciarTextoChat(doc = typeof document !== 'undefined' ? document : null) {
  const atual = lerTextoChat();
  if (temTextoChatSalvo() && doc && doc.documentElement) {
    doc.documentElement.setAttribute('data-texto-chat', atual);
  }
  const menu = doc && typeof doc.getElementById === 'function' ? doc.getElementById('menu-pessoa') : null;
  if (menu) injetarControleMenuPessoa(menu);
  return atual;
}
