// Implementação modular das 25 ações fechadas (ACOES_CHROME) da Extensão Chrome MV3 v0.4.2.
// Compatível com crates/navegadores/src/chrome.rs e CADERNO-7 §5 (C7-20..C7-23).
// - Construção 100% segura de DOM e execução na aba sem sinks inseguros nem mutação de estilo inline.
// - Agrupamento automático em chrome.tabGroups roxo ("CorpPane", color: "purple").
// - 3 modos: todas, grupo e aprovar.
// - Abertura em 2º plano (ativa: false) com Emulation.setFocusEmulationEnabled.
// - Ocultamento automático do overlay durante print/capturar (try/finally).
// - Cookies por padrão apenas metadados (sem value/storage) + filtro cross-domain.
// - transferir_arquivo estritamente limitado à allowlist_transfer (nasce vazia []).
// - Ação dedicada `muse`: opera estritamente https://muse.ai/* com ponte MAIN sob demanda,
//   watcher por MutationObserver e trava dupla em cartões de aprovação.

import {
  dominioRaiz,
  ehIpPrivadoOuReservado,
  ehIpRedeLocalPermitida,
  filtrarCookiesPorDominios,
  filtrarStoragePorDominios,
  hostCasaComDominios,
  normalizarDominio,
  urlCasaAllowlistTransfer,
  validarDnsUrl,
  validarUrlNavegacao,
  validarUrlTransferencia,
} from './dominios.js';
import { estimarBytesImagemBase64, MAX_PRINT_BYTES, VERSAO_EXTENSAO } from './protocolo.js';
import { PRODUTO } from './produto.js';
import { descreverAcaoOverlay } from './overlay-texto.js';
import {
  HOST_MUSE,
  LIMITES_MUSE,
  OPERACOES_MUSE_ESCRITA,
  URL_MUSE_INICIAL,
  classificarCartaoAprovacaoMuse,
  decidirAprovacaoMuse,
  ehUrlMuse,
  fnMuseAbrirConversa,
  fnMuseClicarAprovacao,
  fnMuseEnviarMensagem,
  fnMuseEsperarEvento,
  fnMuseExpandirPendentePainel,
  fnMuseInspecionarCartaoAprovacao,
  fnMuseInstalarPonteMain,
  fnMuseLerEstado,
  fnMuseLerMensagens,
  fnMuseListarConversas,
  fnMuseNovaConversa,
  fnMusePararGeracao,
  normalizarOperacaoMuse,
  normalizarPoliticaAprovacaoMuse,
} from './muse.js';

export const ACOES_CHROME = Object.freeze([
  'estado',
  'ajuda',
  'listar_abas',
  'abrir',
  'navegar',
  'ativar_aba',
  'fechar_aba',
  'ler',
  'capturar',
  'print',
  'clicar',
  'digitar',
  'preencher',
  'preencher_cofre',
  'selecionar',
  'tecla',
  'rolar',
  'esperar',
  'avaliar',
  'cookies',
  'rede',
  'console',
  'transferir_arquivo',
  'baixar',
  'limpar_destaques',
  'muse',
]);

export const ACOES_MUTAVEIS = new Set([
  'abrir',
  'navegar',
  'ativar_aba',
  'fechar_aba',
  'clicar',
  'digitar',
  'preencher',
  'preencher_cofre',
  'selecionar',
  'tecla',
  'rolar',
  'avaliar',
  'transferir_arquivo',
  'baixar',
]);

// Ações de escrita/sensíveis que exigem aprovação explícita em mensageiros pessoais protegidos
// mesmo fora do modo "aprovar" (`avaliar` é bloqueado diretamente nesses domínios).
export const ACOES_ESCRITA_MENSAGEIRO = new Set([
  'clicar',
  'digitar',
  'preencher',
  'preencher_cofre',
  'selecionar',
  'tecla',
  'transferir_arquivo',
  'baixar',
]);

export const TITULO_GRUPO_ABAS = PRODUTO;
export const COR_GRUPO_ABAS = 'purple';
export const MAX_TRANSFER_BYTES = 25 * 1024 * 1024;
export const TIMEOUT_TRANSFER_MS = 95_000;
export const MAX_SALTOS_REDIRECT = 5;

const RE_SELETOR_APROVACAO_MUSE =
  /hatch-inline-approval-card|hatch-approval-primary-action|hatch-approval-request-preview|approval-panel|status_pending_approvals_impression|status_collapsed_approval_impression|status_approval_expand_click/i;

function garantirNaoAlvoAprovacaoMuseParams(aba, params) {
  if (!ehUrlMuse(aba?.url || '')) return;
  const candidatos = [
    params?.seletor,
    params?.selector,
    params?.texto,
    params?.text,
  ];
  if (Array.isArray(params?.campos)) {
    for (const c of params.campos) {
      candidatos.push(c?.seletor, c?.selector);
    }
  }
  for (const val of candidatos) {
    if (typeof val === 'string' && RE_SELETOR_APROVACAO_MUSE.test(val)) {
      throw new Error('Interação direta em cartões de aprovação da Meta Muse AI é bloqueada. Use a ação dedicada muse.');
    }
  }
}

function extrairTabIdParam(params) {
  const cru = params?.tabId ?? params?.tab_id;
  if (cru === undefined || cru === null || cru === '') return null;
  const n = Number(cru);
  return Number.isInteger(n) && n > 0 ? n : null;
}

function extrairHost(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function sanitizarNomeArquivoDownload(cru) {
  if (typeof cru !== 'string' || !cru.trim()) return undefined;
  const base = cru
    .trim()
    .replace(/[\\/:*?"<>|\x00-\x1f]/g, '_')
    .replace(/\.{2,}/g, '.')
    .replace(/^\.+/, '')
    .slice(0, 120);
  return base || undefined;
}

function aguardarMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function arrayBufferParaBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let bin = '';
  const bloco = 0x8000;
  for (let i = 0; i < bytes.length; i += bloco) {
    bin += String.fromCharCode(...bytes.subarray(i, i + bloco));
  }
  return btoa(bin);
}

// ---------- Funções estáticas injetadas via chrome.scripting.executeScript ----------
// Regras C7-29.4: somente createElement, textContent e classes/atributos CSS.

function fnLerPagina(maxChars) {
  const limite = Math.min(64_000, Math.max(500, Number(maxChars) || 18_000));
  const selecao = String(window.getSelection?.()?.toString?.() || '').trim().slice(0, 4_000);
  const textoBruto = String(document.body?.innerText || document.documentElement?.innerText || '').trim();
  const truncado = textoBruto.length > limite;
  const texto = truncado ? textoBruto.slice(0, limite) : textoBruto;
  const links = Array.from(document.querySelectorAll('a[href]'))
    .slice(0, 40)
    .map((a) => ({
      texto: String(a.textContent || '').trim().slice(0, 120),
      href: String(a.href || '').slice(0, 512),
    }))
    .filter((l) => l.href.startsWith('http://') || l.href.startsWith('https://'));
  return {
    titulo: String(document.title || '').slice(0, 240),
    url: String(location.href || '').slice(0, 2048),
    selecao,
    texto,
    truncado,
    links,
  };
}

function fnLocalizarAlvo(seletor, textoAlvo, x, y) {
  const idCss = '__orq_destaque_css';
  if (!document.getElementById(idCss)) {
    const st = document.createElement('style');
    st.id = idCss;
    st.textContent = '[data-orq-destaque="1"]{outline:2px solid #7c3aed !important;outline-offset:2px !important;}';
    (document.head || document.documentElement).append(st);
  }
  const temPonto = typeof x === 'number' && typeof y === 'number';
  let el = null;
  if (seletor) {
    el = document.querySelector(seletor);
  } else if (textoAlvo) {
    const alvoLower = String(textoAlvo).trim().toLowerCase();
    const candidatos = document.querySelectorAll('button, a, [role="button"], input[type="submit"], input[type="button"], label, summary, [tabindex]');
    for (const c of candidatos) {
      const txt = String(c.textContent || c.getAttribute('aria-label') || c.value || '').trim().toLowerCase();
      if (txt && (txt === alvoLower || txt.includes(alvoLower))) {
        el = c;
        break;
      }
    }
  } else if (temPonto) {
    el = document.elementFromPoint(x, y);
  }
  if (!el) {
    if (!seletor && !textoAlvo && temPonto) {
      return {
        ok: true,
        tag: 'ponto',
        texto: '',
        caixa: { x: Math.round(x), y: Math.round(y), width: 0, height: 0 },
        focavel: false,
        ehCampo: false,
      };
    }
    return { ok: false, erro: 'Elemento não encontrado na página.' };
  }
  const selMuseBloq =
    '[data-testid="hatch-inline-approval-card"], [data-testid="approval-panel-header"], [data-testid="hatch-approval-request-preview"], [data-hatch-approval-primary-action], [data-pel-impression="status_pending_approvals_impression"], [data-pel-impression="status_collapsed_approval_impression"], [data-pel-click="status_approval_expand_click"]';
  if (typeof el.closest === 'function' && el.closest(selMuseBloq)) {
    return { ok: false, erro: 'Cartão de aprovação da Meta Muse AI só pode ser acionado pela ação muse.' };
  }
  el.setAttribute('data-orq-destaque', '1');
  if (!temPonto && typeof el.scrollIntoView === 'function') {
    el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
  }
  const r = el.getBoundingClientRect?.() || { left: 0, top: 0, width: 0, height: 0 };
  const cx = temPonto && !seletor && !textoAlvo ? Math.round(x) : Math.round(r.left + r.width / 2);
  const cy = temPonto && !seletor && !textoAlvo ? Math.round(y) : Math.round(r.top + r.height / 2);
  const tag = String(el.tagName || '').toLowerCase();
  const ehCampo = tag === 'input' || tag === 'textarea' || tag === 'select' || Boolean(el.isContentEditable);
  return {
    ok: true,
    tag,
    texto: String(el.textContent || el.getAttribute?.('aria-label') || '').trim().slice(0, 120),
    caixa: { x: cx, y: cy, width: Math.round(r.width), height: Math.round(r.height) },
    focavel: ehCampo || typeof el.focus === 'function',
    ehCampo,
  };
}

function extrairOrigemHttps(url) {
  try {
    const u = new URL(String(url || ''));
    if (u.protocol !== 'https:') return '';
    return u.origin.toLowerCase();
  } catch {
    return '';
  }
}

function normalizarListaOrigensCofre(lista) {
  if (!Array.isArray(lista)) return [];
  const out = [];
  for (const item of lista) {
    const orig = extrairOrigemHttps(item);
    if (orig && !out.includes(orig)) out.push(orig);
  }
  return out;
}

function fnFocarCampoLoginCofre(tipoCampo, seletor, permitirFocoAtual) {
  const idCss = '__orq_destaque_css';
  if (!document.getElementById(idCss)) {
    const st = document.createElement('style');
    st.id = idCss;
    st.textContent = '[data-orq-destaque="1"]{outline:2px solid #7c3aed !important;outline-offset:2px !important;}';
    (document.head || document.documentElement).append(st);
  }
  const visivel = (el) => {
    if (!el || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect?.();
    return Boolean(r && r.width > 0 && r.height > 0);
  };
  const tipo = String(tipoCampo || 'senha').trim().toLowerCase();
  const ignoradosTexto = new Set(['hidden', 'password', 'checkbox', 'radio', 'submit', 'button', 'file', 'search', 'image', 'reset', 'range', 'color']);
  const ehInputTexto = (el) => {
    if (!el || String(el.tagName || '').toLowerCase() !== 'input') return false;
    const t = String(el.getAttribute('type') || 'text').trim().toLowerCase();
    return !ignoradosTexto.has(t);
  };
  const textoCampo = (el) =>
    [
      el.getAttribute('autocomplete') || '',
      el.getAttribute('name') || '',
      el.getAttribute('id') || '',
      el.getAttribute('placeholder') || '',
      el.getAttribute('aria-label') || '',
      el.getAttribute('data-testid') || '',
    ]
      .join(' ')
      .toLowerCase();

  let el = null;
  if (seletor) {
    el = document.querySelector(seletor);
  } else if (tipo === 'senha' || tipo === 'password') {
    const senhas = Array.from(document.querySelectorAll('input[type="password"]'));
    el = senhas.find(visivel) || senhas[0] || null;
    if (!el && permitirFocoAtual) {
      const ativo = document.activeElement;
      if (
        ativo &&
        ativo !== document.body &&
        (String(ativo.tagName || '').toLowerCase() === 'input' || ativo.isContentEditable) &&
        visivel(ativo)
      ) {
        el = ativo;
      }
    }
  } else if (tipo === 'usuario' || tipo === 'username' || tipo === 'email') {
    const inputs = Array.from(document.querySelectorAll('input')).filter((i) => ehInputTexto(i) && visivel(i));
    el =
      inputs.find((i) => {
        const t = String(i.getAttribute('type') || '').toLowerCase();
        const ac = String(i.getAttribute('autocomplete') || '').toLowerCase();
        return t === 'email' || ac === 'username' || ac === 'email';
      }) ||
      inputs.find((i) => /(e-?mail|user|usuario|usuário|login|cpf|cnpj|codigo|código|consultor|account|conta|matricula|matrícula|identific)/.test(textoCampo(i))) ||
      null;
    if (!el) {
      const senhaVis = Array.from(document.querySelectorAll('input[type="password"]')).find(visivel);
      const raiz = senhaVis?.form || document;
      const todos = Array.from(raiz.querySelectorAll('input')).filter(visivel);
      const idxSenha = senhaVis ? todos.indexOf(senhaVis) : -1;
      if (idxSenha > 0) {
        for (let k = idxSenha - 1; k >= 0; k -= 1) {
          if (ehInputTexto(todos[k])) {
            el = todos[k];
            break;
          }
        }
      }
    }
    if (!el && permitirFocoAtual) {
      const ativo = document.activeElement;
      if (ativo && ativo !== document.body && ehInputTexto(ativo) && visivel(ativo)) {
        el = ativo;
      }
    }
  } else if (tipo === 'totp' || tipo === 'otp' || tipo === '2fa') {
    const inputs = Array.from(document.querySelectorAll('input')).filter((i) => ehInputTexto(i) && visivel(i));
    el =
      inputs.find((i) => String(i.getAttribute('autocomplete') || '').toLowerCase() === 'one-time-code') ||
      inputs.find((i) => /(totp|otp|2fa|two.?factor|verific|codigo|código|token|code|pin)/.test(textoCampo(i))) ||
      inputs.find((i) => String(i.getAttribute('inputmode') || '').toLowerCase() === 'numeric') ||
      null;
    if (!el && permitirFocoAtual) {
      const ativo = document.activeElement;
      if (ativo && ativo !== document.body && ehInputTexto(ativo) && visivel(ativo)) {
        el = ativo;
      }
    }
  } else {
    const inputs = Array.from(document.querySelectorAll('input, textarea')).filter(visivel);
    el = inputs.find((i) => textoCampo(i).includes(tipo)) || null;
    if (!el && permitirFocoAtual) {
      const ativo = document.activeElement;
      if (
        ativo &&
        ativo !== document.body &&
        (String(ativo.tagName || '').toLowerCase() === 'input' || ativo.isContentEditable) &&
        visivel(ativo)
      ) {
        el = ativo;
      }
    }
  }

  if (!el || el === document.body) {
    return {
      ok: false,
      erro: seletor
        ? `Campo "${tipo}" não encontrado: ${seletor}`
        : `Nenhum campo visível para "${tipo}" encontrado na aba (informe seletor ou foque o campo).`,
    };
  }
  const selMuseBloq =
    '[data-testid="hatch-inline-approval-card"], [data-testid="approval-panel-header"], [data-testid="hatch-approval-request-preview"], [data-hatch-approval-primary-action], [data-pel-impression="status_pending_approvals_impression"], [data-pel-impression="status_collapsed_approval_impression"], [data-pel-click="status_approval_expand_click"]';
  if (typeof el.closest === 'function' && el.closest(selMuseBloq)) {
    return { ok: false, erro: 'Cartão de aprovação da Meta Muse AI só pode ser acionado pela ação muse.' };
  }
  for (const ant of document.querySelectorAll('[data-orq-cofre-alvo="1"]')) {
    ant.removeAttribute('data-orq-cofre-alvo');
  }
  el.setAttribute('data-orq-cofre-alvo', '1');
  el.setAttribute('data-orq-destaque', '1');
  if (typeof el.scrollIntoView === 'function') {
    el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
  }
  if (typeof el.focus === 'function') el.focus();
  const r = el.getBoundingClientRect?.() || { left: 0, top: 0, width: 0, height: 0 };
  return {
    ok: true,
    tag: String(el.tagName || '').toLowerCase(),
    tipo: String(el.getAttribute?.('type') || '').toLowerCase(),
    caixa: { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) },
  };
}

function fnFocarCampoParaDigitacao(seletor) {
  const idCss = '__orq_destaque_css';
  if (!document.getElementById(idCss)) {
    const st = document.createElement('style');
    st.id = idCss;
    st.textContent = '[data-orq-destaque="1"]{outline:2px solid #7c3aed !important;outline-offset:2px !important;}';
    (document.head || document.documentElement).append(st);
  }
  const el = seletor ? document.querySelector(seletor) : document.activeElement;
  if (!el || el === document.body) {
    return { ok: false, erro: `Campo não encontrado: ${seletor || '(foco atual)'}` };
  }
  const selMuseBloq =
    '[data-testid="hatch-inline-approval-card"], [data-testid="approval-panel-header"], [data-testid="hatch-approval-request-preview"], [data-hatch-approval-primary-action], [data-pel-impression="status_pending_approvals_impression"], [data-pel-impression="status_collapsed_approval_impression"], [data-pel-click="status_approval_expand_click"]';
  if (typeof el.closest === 'function' && el.closest(selMuseBloq)) {
    return { ok: false, erro: 'Cartão de aprovação da Meta Muse AI só pode ser acionado pela ação muse.' };
  }
  el.setAttribute('data-orq-destaque', '1');
  if (typeof el.scrollIntoView === 'function') {
    el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
  }
  if (typeof el.focus === 'function') el.focus();
  const r = el.getBoundingClientRect?.() || { left: 0, top: 0, width: 0, height: 0 };
  return {
    ok: true,
    tag: String(el.tagName || '').toLowerCase(),
    contentEditable: Boolean(el.isContentEditable),
    caixa: { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) },
  };
}

function fnObterPontoRolagem(seletor, x, y) {
  if (seletor) {
    const el = document.querySelector(seletor);
    if (!el) return { ok: false, erro: `Elemento para rolagem não encontrado: ${seletor}` };
    const r = el.getBoundingClientRect?.() || { left: 0, top: 0, width: 0, height: 0 };
    return {
      ok: true,
      x: Math.round(r.left + r.width / 2),
      y: Math.round(r.top + r.height / 2),
      scroll_x: Math.round(window.scrollX),
      scroll_y: Math.round(window.scrollY),
    };
  }
  return {
    ok: true,
    x: typeof x === 'number' ? Math.round(x) : Math.round((window.innerWidth || 800) / 2),
    y: typeof y === 'number' ? Math.round(y) : Math.round((window.innerHeight || 600) / 2),
    scroll_x: Math.round(window.scrollX),
    scroll_y: Math.round(window.scrollY),
  };
}

const TECLAS_ESPECIAIS_CDP = Object.freeze({
  enter: { key: 'Enter', code: 'Enter', vk: 13, text: '\r' },
  return: { key: 'Enter', code: 'Enter', vk: 13, text: '\r' },
  tab: { key: 'Tab', code: 'Tab', vk: 9, text: '' },
  escape: { key: 'Escape', code: 'Escape', vk: 27, text: '' },
  esc: { key: 'Escape', code: 'Escape', vk: 27, text: '' },
  backspace: { key: 'Backspace', code: 'Backspace', vk: 8, text: '' },
  delete: { key: 'Delete', code: 'Delete', vk: 46, text: '' },
  del: { key: 'Delete', code: 'Delete', vk: 46, text: '' },
  space: { key: ' ', code: 'Space', vk: 32, text: ' ' },
  espaco: { key: ' ', code: 'Space', vk: 32, text: ' ' },
  arrowup: { key: 'ArrowUp', code: 'ArrowUp', vk: 38, text: '' },
  up: { key: 'ArrowUp', code: 'ArrowUp', vk: 38, text: '' },
  arrowdown: { key: 'ArrowDown', code: 'ArrowDown', vk: 40, text: '' },
  down: { key: 'ArrowDown', code: 'ArrowDown', vk: 40, text: '' },
  arrowleft: { key: 'ArrowLeft', code: 'ArrowLeft', vk: 37, text: '' },
  left: { key: 'ArrowLeft', code: 'ArrowLeft', vk: 37, text: '' },
  arrowright: { key: 'ArrowRight', code: 'ArrowRight', vk: 39, text: '' },
  right: { key: 'ArrowRight', code: 'ArrowRight', vk: 39, text: '' },
  home: { key: 'Home', code: 'Home', vk: 36, text: '' },
  end: { key: 'End', code: 'End', vk: 35, text: '' },
  pageup: { key: 'PageUp', code: 'PageUp', vk: 33, text: '' },
  pagedown: { key: 'PageDown', code: 'PageDown', vk: 34, text: '' },
  insert: { key: 'Insert', code: 'Insert', vk: 45, text: '' },
});

export function normalizarTeclaCdp(teclaCru, modificadoresObj = {}) {
  let bruta = String(teclaCru || 'Enter').trim();
  if (!bruta) bruta = 'Enter';
  let modifiers = 0;
  if (modificadoresObj?.alt) modifiers |= 1;
  if (modificadoresObj?.ctrl || modificadoresObj?.control) modifiers |= 2;
  if (modificadoresObj?.meta || modificadoresObj?.win || modificadoresObj?.cmd) modifiers |= 4;
  if (modificadoresObj?.shift) modifiers |= 8;

  let base = bruta;
  if (bruta.includes('+') && bruta.length > 1) {
    const partes = bruta.split('+').map((p) => p.trim()).filter(Boolean);
    if (partes.length > 1) {
      base = partes[partes.length - 1];
      for (const mod of partes.slice(0, -1)) {
        const m = mod.toLowerCase();
        if (m === 'alt') modifiers |= 1;
        else if (m === 'ctrl' || m === 'control') modifiers |= 2;
        else if (m === 'meta' || m === 'cmd' || m === 'command' || m === 'win') modifiers |= 4;
        else if (m === 'shift') modifiers |= 8;
      }
    }
  }

  const lower = base.toLowerCase();
  if (TECLAS_ESPECIAIS_CDP[lower]) {
    const t = TECLAS_ESPECIAIS_CDP[lower];
    return {
      key: t.key,
      code: t.code,
      windowsVirtualKeyCode: t.vk,
      nativeVirtualKeyCode: t.vk,
      text: t.text,
      modifiers,
    };
  }
  const fMatch = /^f(\d{1,2})$/i.exec(base);
  if (fMatch) {
    const num = Number(fMatch[1]);
    if (num >= 1 && num <= 24) {
      const vk = 111 + num;
      return {
        key: `F${num}`,
        code: `F${num}`,
        windowsVirtualKeyCode: vk,
        nativeVirtualKeyCode: vk,
        text: '',
        modifiers,
      };
    }
  }
  if (base.length === 1) {
    const ch = base;
    if (ch >= 'a' && ch <= 'z') {
      const upper = ch.toUpperCase();
      return {
        key: ch,
        code: `Key${upper}`,
        windowsVirtualKeyCode: upper.charCodeAt(0),
        nativeVirtualKeyCode: upper.charCodeAt(0),
        text: ch,
        modifiers,
      };
    }
    if (ch >= 'A' && ch <= 'Z') {
      return {
        key: ch,
        code: `Key${ch}`,
        windowsVirtualKeyCode: ch.charCodeAt(0),
        nativeVirtualKeyCode: ch.charCodeAt(0),
        text: ch,
        modifiers,
      };
    }
    if (ch >= '0' && ch <= '9') {
      return {
        key: ch,
        code: `Digit${ch}`,
        windowsVirtualKeyCode: ch.charCodeAt(0),
        nativeVirtualKeyCode: ch.charCodeAt(0),
        text: ch,
        modifiers,
      };
    }
    return {
      key: ch,
      code: '',
      windowsVirtualKeyCode: ch.charCodeAt(0),
      nativeVirtualKeyCode: ch.charCodeAt(0),
      text: ch,
      modifiers,
    };
  }
  return {
    key: base,
    code: base,
    windowsVirtualKeyCode: 0,
    nativeVirtualKeyCode: 0,
    text: '',
    modifiers,
  };
}

function fnDestacarEClicar(seletor, textoAlvo, x, y) {
  const idCss = '__orq_destaque_css';
  if (!document.getElementById(idCss)) {
    const st = document.createElement('style');
    st.id = idCss;
    st.textContent = '[data-orq-destaque="1"]{outline:2px solid #7c3aed !important;outline-offset:2px !important;}';
    (document.head || document.documentElement).append(st);
  }
  let el = null;
  if (seletor) {
    el = document.querySelector(seletor);
  } else if (textoAlvo) {
    const alvoLower = String(textoAlvo).trim().toLowerCase();
    const candidatos = document.querySelectorAll('button, a, [role="button"], input[type="submit"], input[type="button"], label, summary');
    for (const c of candidatos) {
      const txt = String(c.textContent || c.getAttribute('aria-label') || c.value || '').trim().toLowerCase();
      if (txt && (txt === alvoLower || txt.includes(alvoLower))) {
        el = c;
        break;
      }
    }
  } else if (typeof x === 'number' && typeof y === 'number') {
    el = document.elementFromPoint(x, y);
  }
  if (!el) return { ok: false, erro: 'Elemento não encontrado na página.' };
  const selMuseBloq =
    '[data-testid="hatch-inline-approval-card"], [data-testid="approval-panel-header"], [data-testid="hatch-approval-request-preview"], [data-hatch-approval-primary-action], [data-pel-impression="status_pending_approvals_impression"], [data-pel-impression="status_collapsed_approval_impression"], [data-pel-click="status_approval_expand_click"]';
  if (typeof el.closest === 'function' && el.closest(selMuseBloq)) {
    return { ok: false, erro: 'Cartão de aprovação da Meta Muse AI só pode ser acionado pela ação muse.' };
  }
  el.setAttribute('data-orq-destaque', '1');
  if (typeof el.scrollIntoView === 'function') {
    el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
  }
  if (typeof el.focus === 'function') el.focus();
  if (typeof el.click === 'function') el.click();
  else el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
  const r = el.getBoundingClientRect?.() || { left: 0, top: 0, width: 0, height: 0 };
  return {
    ok: true,
    tag: String(el.tagName || '').toLowerCase(),
    texto: String(el.textContent || el.getAttribute?.('aria-label') || '').trim().slice(0, 120),
    caixa: { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) },
  };
}

function fnDigitarOuPreencher(itens, limparAntes, enviarEnter) {
  const idCss = '__orq_destaque_css';
  if (!document.getElementById(idCss)) {
    const st = document.createElement('style');
    st.id = idCss;
    st.textContent = '[data-orq-destaque="1"]{outline:2px solid #7c3aed !important;outline-offset:2px !important;}';
    (document.head || document.documentElement).append(st);
  }
  const definirValorNativo = (el, val) => {
    const proto = el instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : el instanceof HTMLInputElement
        ? HTMLInputElement.prototype
        : null;
    const desc = proto ? Object.getOwnPropertyDescriptor(proto, 'value') : null;
    if (desc && typeof desc.set === 'function') {
      desc.set.call(el, val);
    } else if ('value' in el) {
      el.value = val;
    } else if (el.isContentEditable) {
      el.textContent = val;
    }
  };

  const selMuseBloq =
    '[data-testid="hatch-inline-approval-card"], [data-testid="approval-panel-header"], [data-testid="hatch-approval-request-preview"], [data-hatch-approval-primary-action], [data-pel-impression="status_pending_approvals_impression"], [data-pel-impression="status_collapsed_approval_impression"], [data-pel-click="status_approval_expand_click"]';
  const preenchidos = [];
  for (const item of itens) {
    const el = item.seletor ? document.querySelector(item.seletor) : document.activeElement;
    if (!el || el === document.body) {
      return { ok: false, erro: `Campo não encontrado: ${item.seletor || '(foco atual)'}` };
    }
    if (typeof el.closest === 'function' && el.closest(selMuseBloq)) {
      return { ok: false, erro: 'Cartão de aprovação da Meta Muse AI só pode ser acionado pela ação muse.' };
    }
    el.setAttribute('data-orq-destaque', '1');
    if (typeof el.focus === 'function') el.focus();
    const anterior = 'value' in el ? String(el.value ?? '') : String(el.textContent ?? '');
    const novoValor = limparAntes ? String(item.valor ?? '') : `${anterior}${String(item.valor ?? '')}`;
    definirValorNativo(el, novoValor);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    if (enviarEnter) {
      el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', bubbles: true }));
      el.dispatchEvent(new KeyboardEvent('keyup', { key: 'Enter', code: 'Enter', bubbles: true }));
      if (el.form && typeof el.form.requestSubmit === 'function') {
        el.form.requestSubmit();
      }
    }
    preenchidos.push({ seletor: item.seletor || 'ativo', tamanho: novoValor.length });
  }
  return { ok: true, preenchidos };
}

function fnSelecionar(seletor, valor, rotulo) {
  const el = document.querySelector(seletor);
  if (!el || el.tagName !== 'SELECT') {
    return { ok: false, erro: `Seletor não aponta para <select>: ${seletor}` };
  }
  const opcoes = Array.from(el.options || []);
  let escolhida = null;
  if (valor !== undefined && valor !== null) {
    escolhida = opcoes.find((o) => o.value === String(valor));
  }
  if (!escolhida && rotulo) {
    const rLow = String(rotulo).trim().toLowerCase();
    escolhida = opcoes.find((o) => String(o.textContent || '').trim().toLowerCase() === rLow || String(o.textContent || '').trim().toLowerCase().includes(rLow));
  }
  if (!escolhida) return { ok: false, erro: 'Opção não encontrada no <select>.' };
  el.setAttribute('data-orq-destaque', '1');
  el.value = escolhida.value;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  return { ok: true, valor: escolhida.value, rotulo: String(escolhida.textContent || '').trim() };
}

function fnVerificarFocoCartaoMuse() {
  const alvo = document.activeElement;
  const selMuseBloq =
    '[data-testid="hatch-inline-approval-card"], [data-testid="approval-panel-header"], [data-testid="hatch-approval-request-preview"], [data-hatch-approval-primary-action], [data-pel-impression="status_pending_approvals_impression"], [data-pel-impression="status_collapsed_approval_impression"], [data-pel-click="status_approval_expand_click"]';
  if (alvo && typeof alvo.closest === 'function' && alvo.closest(selMuseBloq)) {
    return { bloqueado: true };
  }
  return { bloqueado: false };
}

function fnEnviarTecla(tecla, modificadores) {
  const alvo = document.activeElement || document.body || document.documentElement;
  const selMuseBloq =
    '[data-testid="hatch-inline-approval-card"], [data-testid="approval-panel-header"], [data-testid="hatch-approval-request-preview"], [data-hatch-approval-primary-action], [data-pel-impression="status_pending_approvals_impression"], [data-pel-impression="status_collapsed_approval_impression"], [data-pel-click="status_approval_expand_click"]';
  if (alvo && typeof alvo.closest === 'function' && alvo.closest(selMuseBloq)) {
    return { ok: false, erro: 'Cartão de aprovação da Meta Muse AI só pode ser acionado pela ação muse.' };
  }
  const opts = {
    key: String(tecla || 'Enter'),
    code: String(tecla || 'Enter'),
    ctrlKey: Boolean(modificadores?.ctrl),
    altKey: Boolean(modificadores?.alt),
    shiftKey: Boolean(modificadores?.shift),
    metaKey: Boolean(modificadores?.meta),
    bubbles: true,
    cancelable: true,
  };
  alvo.dispatchEvent(new KeyboardEvent('keydown', opts));
  alvo.dispatchEvent(new KeyboardEvent('keyup', opts));
  return { ok: true, tecla: opts.key };
}

function fnRolar(dx, dy, para, seletor) {
  if (seletor) {
    const el = document.querySelector(seletor);
    if (!el) return { ok: false, erro: `Elemento para rolagem não encontrado: ${seletor}` };
    el.scrollIntoView({ block: 'center', behavior: 'instant' });
  } else if (para === 'topo') {
    window.scrollTo(0, 0);
  } else if (para === 'fim') {
    window.scrollTo(0, document.documentElement.scrollHeight);
  } else {
    window.scrollBy(Number(dx) || 0, Number(dy) || 400);
  }
  return { ok: true, scroll_x: Math.round(window.scrollX), scroll_y: Math.round(window.scrollY) };
}

function fnVerificarCondicaoEspera(seletor, texto, ausente) {
  let presente = false;
  if (seletor) {
    presente = Boolean(document.querySelector(seletor));
  } else if (texto) {
    const corpo = String(document.body?.innerText || '').toLowerCase();
    presente = corpo.includes(String(texto).toLowerCase());
  }
  return ausente ? !presente : presente;
}

function fnLimparDestaques() {
  const marcados = document.querySelectorAll('[data-orq-destaque]');
  for (const el of marcados) el.removeAttribute('data-orq-destaque');
  const st = document.getElementById('__orq_destaque_css');
  if (st) st.remove();
  return { removidos: marcados.length };
}

function fnExtrairLocalStorage() {
  try {
    const mapa = {};
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k !== null) {
        const v = localStorage.getItem(k);
        if (typeof v === 'string') mapa[k] = v;
      }
    }
    return { origin: location.origin, localStorage: mapa };
  } catch {
    return null;
  }
}

function fnAplicarArquivoEmInput(seletor, nomeArquivo, mime, b64) {
  const input = seletor ? document.querySelector(seletor) : document.querySelector('input[type="file"]');
  if (!input || input.tagName !== 'INPUT' || input.type !== 'file') {
    return { ok: false, erro: 'Campo <input type="file"> não encontrado na aba.' };
  }
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  const arquivo = new File([arr], nomeArquivo, { type: mime || 'application/octet-stream' });
  const dt = new DataTransfer();
  dt.items.add(arquivo);
  input.files = dt.files;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
  return { ok: true, nome: arquivo.name, bytes: arquivo.size, mime: arquivo.type };
}

/**
 * Cria o executor completo das 24 ações sobre `chromeApi` (real ou mock em testes).
 */
export function criarExecutorAcoes({
  chromeApi,
  armazenamento,
  fetchImpl = globalThis.fetch,
  resolverDns = null,
  solicitarAprovacao = null,
  notificarOverlay = null,
  ocultarOverlayParaCaptura = null,
  buffersDebugger = null,
}) {
  const debuggerAnexado = new Set();
  const monitoramentoNavegacao = new Map(); // tabId -> { allowlistTransfer, dominiosBloqueados, violacao }
  const violacoesSsrfAba = new Map(); // tabId -> erro R12
  const buffers = buffersDebugger || {
    rede: new Map(), // tabId -> Array
    console: new Map(), // tabId -> Array
  };

  function garantirBuffer(mapa, tabId) {
    if (!mapa.has(tabId)) mapa.set(tabId, []);
    return mapa.get(tabId);
  }

  async function garantirGrupoRoxo(tabId) {
    if (!chromeApi?.tabs?.group || !chromeApi?.tabGroups?.update) return null;
    const estado = await armazenamento.lerEstadoSessao();
    let grupoId = estado.grupo_id;

    if (typeof grupoId === 'number' && chromeApi.tabGroups.get) {
      try {
        const g = await chromeApi.tabGroups.get(grupoId);
        if (!g || g.id !== grupoId) grupoId = null;
      } catch {
        grupoId = null;
      }
    }

    const opcoes = grupoId !== null ? { tabIds: [tabId], groupId: grupoId } : { tabIds: [tabId] };
    const novoGrupoId = await chromeApi.tabs.group(opcoes);
    await chromeApi.tabGroups.update(novoGrupoId, {
      title: TITULO_GRUPO_ABAS,
      color: COR_GRUPO_ABAS,
    });
    if (novoGrupoId !== estado.grupo_id) {
      await armazenamento.salvarEstadoSessao({ grupo_id: novoGrupoId });
    }
    return novoGrupoId;
  }

  async function listarAbasVisiveis(cfg) {
    const todas = (await chromeApi.tabs.query({})) || [];
    const estado = await armazenamento.lerEstadoSessao();
    const grupoId = estado.grupo_id;

    return todas.filter((t) => {
      const host = extrairHost(t.url || '');
      if (host && cfg.dominios_bloqueados.length > 0 && hostCasaComDominios(host, cfg.dominios_bloqueados)) {
        return false;
      }
      if (cfg.modo === 'grupo') {
        return typeof grupoId === 'number' && t.groupId === grupoId;
      }
      return true;
    });
  }

  async function obterDominiosDoGrupoRoxo(cfg) {
    const estado = await armazenamento.lerEstadoSessao();
    const grupoId = estado.grupo_id;
    if (typeof grupoId !== 'number') return [];
    const todas = (await chromeApi.tabs.query({})) || [];
    const doms = new Set();
    for (const t of todas) {
      if (t.groupId !== grupoId || !t.url) continue;
      const host = normalizarDominio(t.url);
      if (!host) continue;
      if (cfg.dominios_bloqueados.length > 0 && hostCasaComDominios(host, cfg.dominios_bloqueados)) {
        continue;
      }
      doms.add(host);
      if (host.startsWith('www.')) {
        const semWww = normalizarDominio(host.slice(4));
        if (semWww && !(cfg.dominios_bloqueados.length > 0 && hostCasaComDominios(semWww, cfg.dominios_bloqueados))) {
          doms.add(semWww);
        }
      }
    }
    return [...doms];
  }

  /**
   * Retorna exclusivamente os hosts exatos das abas no grupo roxo (sem strip de `www.`),
   * usado por `baixar` para cumprir C7-20.3 sem liberar subdomínios irmãos.
   */
  async function obterHostsExatosDoGrupoRoxo(cfg) {
    const estado = await armazenamento.lerEstadoSessao();
    const grupoId = estado.grupo_id;
    if (typeof grupoId !== 'number') return new Set();
    const todas = (await chromeApi.tabs.query({})) || [];
    const hosts = new Set();
    for (const t of todas) {
      if (t.groupId !== grupoId || !t.url) continue;
      const host = normalizarDominio(t.url);
      if (!host) continue;
      if (cfg.dominios_bloqueados.length > 0 && hostCasaComDominios(host, cfg.dominios_bloqueados)) {
        continue;
      }
      hosts.add(host);
    }
    return hosts;
  }

  async function resolverAbaAlvo(params, cfg, exigirExistente = true) {
    const tabIdParam = extrairTabIdParam(params);
    const estado = await armazenamento.lerEstadoSessao();
    const grupoId = estado.grupo_id;

    let aba = null;
    if (tabIdParam !== null) {
      try {
        aba = await chromeApi.tabs.get(tabIdParam);
      } catch {
        aba = null;
      }
    } else {
      const ativas = (await chromeApi.tabs.query({ active: true, currentWindow: true })) || [];
      aba = ativas[0] || null;
      if (cfg.modo === 'grupo' && (!aba || aba.groupId !== grupoId)) {
        const abasGrupo = await listarAbasVisiveis(cfg);
        aba = abasGrupo.find((t) => t.active) || abasGrupo[0] || null;
      }
    }

    if (!aba) {
      if (exigirExistente) throw new Error('Nenhuma aba disponível para executar esta ação.');
      return null;
    }

    const host = extrairHost(aba.url || '');
    if (host && cfg.dominios_bloqueados.length > 0 && hostCasaComDominios(host, cfg.dominios_bloqueados)) {
      throw new Error(`Domínio bloqueado pelas configurações da pessoa: ${host}`);
    }
    if (cfg.modo === 'grupo' && (typeof grupoId !== 'number' || aba.groupId !== grupoId)) {
      throw new Error(`Modo grupo ativo: a aba selecionada não pertence ao grupo roxo ${PRODUTO}.`);
    }
    return aba;
  }

  async function anexarDebugger(tabId, cfg) {
    if (!cfg.usar_debugger || !chromeApi?.debugger?.attach) return false;
    if (debuggerAnexado.has(tabId)) return true;
    try {
      await chromeApi.debugger.attach({ tabId }, '1.3');
      debuggerAnexado.add(tabId);
      return true;
    } catch {
      return false;
    }
  }

  const focoEmuladoAplicado = new Set();

  async function desanexarDebugger(tabId) {
    focoEmuladoAplicado.delete(tabId);
    if (!debuggerAnexado.has(tabId) || !chromeApi?.debugger?.detach) return;
    try {
      await chromeApi.debugger.detach({ tabId });
    } catch {
      // ignora se já desconectado
    } finally {
      debuggerAnexado.delete(tabId);
    }
  }

  async function desanexarTodosDebuggers() {
    for (const tabId of [...debuggerAnexado]) {
      await desanexarDebugger(tabId);
    }
  }

  async function aplicarFocoEmuladoSegundoPlano(tabId, cfg) {
    if (focoEmuladoAplicado.has(tabId) && debuggerAnexado.has(tabId)) return true;
    const ok = await anexarDebugger(tabId, cfg);
    if (!ok || !chromeApi?.debugger?.sendCommand) return false;
    try {
      await chromeApi.debugger.sendCommand({ tabId }, 'Emulation.setFocusEmulationEnabled', { enabled: true });
      focoEmuladoAplicado.add(tabId);
      return true;
    } catch {
      return false;
    }
  }

  async function despacharTeclaCdp(tabId, teclaInfo) {
    const modSemTexto = (teclaInfo.modifiers & ~8) !== 0;
    const temTexto = Boolean(teclaInfo.text) && !modSemTexto;
    await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchKeyEvent', {
      type: 'rawKeyDown',
      modifiers: teclaInfo.modifiers,
      key: teclaInfo.key,
      code: teclaInfo.code,
      windowsVirtualKeyCode: teclaInfo.windowsVirtualKeyCode,
      nativeVirtualKeyCode: teclaInfo.nativeVirtualKeyCode,
    });
    if (temTexto) {
      await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchKeyEvent', {
        type: 'char',
        modifiers: teclaInfo.modifiers,
        text: teclaInfo.text,
        unmodifiedText: teclaInfo.text,
        key: teclaInfo.key,
        code: teclaInfo.code,
        windowsVirtualKeyCode: teclaInfo.windowsVirtualKeyCode,
        nativeVirtualKeyCode: teclaInfo.nativeVirtualKeyCode,
      });
    }
    await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchKeyEvent', {
      type: 'keyUp',
      modifiers: teclaInfo.modifiers,
      key: teclaInfo.key,
      code: teclaInfo.code,
      windowsVirtualKeyCode: teclaInfo.windowsVirtualKeyCode,
      nativeVirtualKeyCode: teclaInfo.nativeVirtualKeyCode,
    });
  }

  function resolverBotaoMouseCdp(cru) {
    const b = String(cru || 'left').trim().toLowerCase();
    if (b === 'direito' || b === 'right') return { button: 'right', buttons: 2 };
    if (b === 'meio' || b === 'middle') return { button: 'middle', buttons: 4 };
    return { button: 'left', buttons: 1 };
  }

  async function despacharMouseCdp(tabId, opts) {
    const x = Math.round(Number(opts.x) || 0);
    const y = Math.round(Number(opts.y) || 0);
    const { button, buttons } = resolverBotaoMouseCdp(opts.botao);
    await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchMouseEvent', {
      type: 'mouseMoved',
      x,
      y,
      button: 'none',
      buttons: 0,
    });
    if (opts.mover || opts.apenas_mover) {
      return { modo: 'mover', botao: button, cliques: 0, x, y };
    }
    if (opts.arrastarPara) {
      const x2 = Math.round(Number(opts.arrastarPara.x) || 0);
      const y2 = Math.round(Number(opts.arrastarPara.y) || 0);
      await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchMouseEvent', {
        type: 'mousePressed',
        x,
        y,
        button,
        buttons,
        clickCount: 1,
      });
      const passos = 8;
      for (let i = 1; i <= passos; i++) {
        const px = Math.round(x + ((x2 - x) * i) / passos);
        const py = Math.round(y + ((y2 - y) * i) / passos);
        await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchMouseEvent', {
          type: 'mouseMoved',
          x: px,
          y: py,
          button,
          buttons,
        });
      }
      await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchMouseEvent', {
        type: 'mouseReleased',
        x: x2,
        y: y2,
        button,
        buttons: 0,
        clickCount: 1,
      });
      return { modo: 'arrastar', botao: button, cliques: 1, x, y, para_x: x2, para_y: y2 };
    }
    const cliques = opts.duplo || opts.cliques === 2 ? 2 : Math.min(3, Math.max(1, Number(opts.cliques) || 1));
    for (let i = 1; i <= cliques; i++) {
      await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchMouseEvent', {
        type: 'mousePressed',
        x,
        y,
        button,
        buttons,
        clickCount: i,
      });
      await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchMouseEvent', {
        type: 'mouseReleased',
        x,
        y,
        button,
        buttons: 0,
        clickCount: i,
      });
    }
    return { modo: cliques > 1 ? 'duplo_clique' : 'clique', botao: button, cliques, x, y };
  }

  async function digitarTextoCdpNaAba(tabId, texto, { limpar = false, enviar = false, teclaATecla = false, atrasoMs = 15 } = {}) {
    if (limpar) {
      await despacharTeclaCdp(tabId, normalizarTeclaCdp('Control+a'));
      await despacharTeclaCdp(tabId, normalizarTeclaCdp('Backspace'));
    }
    const linhas = String(texto).split(/\r?\n/);
    const atraso = Math.min(120, Math.max(0, Number(atrasoMs) || 0));
    for (let idx = 0; idx < linhas.length; idx++) {
      const linha = linhas[idx];
      if (linha) {
        if (teclaATecla) {
          for (const ch of linha) {
            await chromeApi.debugger.sendCommand({ tabId }, 'Input.insertText', { text: ch });
            if (atraso > 0) await aguardarMs(atraso);
          }
        } else {
          await chromeApi.debugger.sendCommand({ tabId }, 'Input.insertText', { text: linha });
        }
      }
      if (idx < linhas.length - 1) {
        await despacharTeclaCdp(tabId, normalizarTeclaCdp('Shift+Enter'));
      }
    }
    if (enviar) {
      await despacharTeclaCdp(tabId, normalizarTeclaCdp('Enter'));
    }
  }

  async function aguardarAbaCompleta(tabId, limiteMs = 12_000) {
    if (!chromeApi?.tabs?.get) return null;
    const teto = Date.now() + Math.min(20_000, Math.max(200, limiteMs));
    while (Date.now() < teto) {
      const atual = await chromeApi.tabs.get(tabId).catch(() => null);
      if (!atual || atual.status !== 'loading') return atual;
      await aguardarMs(150);
    }
    return chromeApi.tabs.get(tabId).catch(() => null);
  }

  function ehAcessoTotal(cfg) {
    return cfg?.modo === 'acesso_total';
  }

  async function verificarDominioNovoSeNecessario(
    dominio,
    acao,
    contexto,
    cfg,
    prazoRestanteMs = null,
    decorridoMs = 0,
  ) {
    if (ehAcessoTotal(cfg) || !cfg.perguntar_dominio_novo || !dominio) return false;
    if (hostCasaComDominios(dominio, cfg.dominios_autorizados)) return false;
    if (!solicitarAprovacao) return false;

    const decisao = await solicitarAprovacao({
      tipo: 'dominio_novo',
      acao,
      dominio,
      contexto,
      prazo_restante_ms: prazoRestanteMs,
      decorrido_ms: decorridoMs,
    });
    if (decisao?.expirado) {
      throw new Error(`Aprovação expirada por tempo limite para o domínio "${dominio}".`);
    }
    if (decisao?.cancelado) {
      throw new Error('Aprovação cancelada ao pausar ou parar a extensão.');
    }
    if (!decisao || decisao.decisao === 'negar') {
      throw new Error(`Acesso ao domínio novo "${dominio}" negado pela pessoa.`);
    }
    if (decisao.decisao === 'sempre') {
      await armazenamento.salvarConfig({
        dominios_autorizados: [...cfg.dominios_autorizados, dominio],
      });
    }
    return true;
  }

  function hostEmMensageiroProtegido(host, cfg) {
    if (ehAcessoTotal(cfg)) return '';
    const h = normalizarDominio(host || '');
    if (!h) return '';
    const lista = Array.isArray(cfg?.mensageiros_protegidos) ? cfg.mensageiros_protegidos : [];
    if (lista.length === 0) return '';
    return hostCasaComDominios(h, lista) ? h : '';
  }

  // Para cookies: domínio pai (ex.: whatsapp.com) também abrange cookies enviados a web.whatsapp.com.
  function dominioAbrangeMensageiroProtegido(dom, cfg) {
    if (ehAcessoTotal(cfg)) return '';
    const d = normalizarDominio(dom || '');
    if (!d) return '';
    const lista = Array.isArray(cfg?.mensageiros_protegidos) ? cfg.mensageiros_protegidos : [];
    for (const item of lista) {
      const m = normalizarDominio(item || '');
      if (!m) continue;
      if (d === m || d.endsWith('.' + m) || m.endsWith('.' + d)) return m;
    }
    return '';
  }

  async function verificarAprovacaoMensageiroProtegido(
    acao,
    host,
    params,
    contexto,
    cfg,
    prazoRestanteMs = null,
    decorridoMs = 0,
  ) {
    const mensageiro = hostEmMensageiroProtegido(host, cfg);
    if (!mensageiro || !solicitarAprovacao) return false;

    const decisao = await solicitarAprovacao({
      tipo: 'mensageiro_protegido',
      acao,
      dominio: mensageiro,
      contexto,
      resumo: String(params?.url || params?.seletor || params?.selector || params?.texto || params?.text || params?.tecla || acao).slice(0, 140),
      prazo_restante_ms: prazoRestanteMs,
      decorrido_ms: decorridoMs,
    });
    if (decisao?.expirado) {
      throw new Error(`Aprovação expirada por tempo limite para "${acao}" em mensageiro pessoal protegido (${mensageiro}).`);
    }
    if (decisao?.cancelado) {
      throw new Error('Aprovação cancelada ao pausar ou parar a extensão.');
    }
    if (!decisao || decisao.decisao === 'negar') {
      throw new Error(`Ação "${acao}" em mensageiro pessoal protegido (${mensageiro}) negada pela pessoa.`);
    }
    return true;
  }

  async function verificarAprovacaoModoAprovar(
    acao,
    params,
    contexto,
    cfg,
    prazoRestanteMs = null,
    decorridoMs = 0,
    dominio = '',
  ) {
    if (cfg.modo !== 'aprovar') return false;
    const mutavel = ACOES_MUTAVEIS.has(acao) || (acao === 'cookies' && params?.apenasMetadados === false);
    if (!mutavel || !solicitarAprovacao) return false;

    const dominioFinal = String(dominio || extrairHost(params?.url || '') || '').trim();
    const decisao = await solicitarAprovacao({
      tipo: 'acao_mutavel',
      acao,
      dominio: dominioFinal,
      contexto,
      resumo: String(params?.url || params?.seletor || params?.tecla || acao).slice(0, 140),
      prazo_restante_ms: prazoRestanteMs,
      decorrido_ms: decorridoMs,
    });
    if (decisao?.expirado) {
      throw new Error(`Aprovação expirada por tempo limite para a ação "${acao}".`);
    }
    if (decisao?.cancelado) {
      throw new Error('Aprovação cancelada ao pausar ou parar a extensão.');
    }
    if (!decisao || decisao.decisao === 'negar') {
      throw new Error(`Ação "${acao}" negada no modo de aprovação humana.`);
    }
    return true;
  }

  function extrairOrigemEHost(url) {
    try {
      const u = new URL(String(url || ''));
      return { origin: u.origin.toLowerCase(), host: u.hostname.toLowerCase() };
    } catch {
      return { origin: '', host: '' };
    }
  }

  async function revalidarAbaAposAprovacao(abaInicial, _cfgInicial, opts = {}) {
    const cfgAtual = await armazenamento.lerConfig();
    if (cfgAtual.pausada) {
      throw new Error('Extensão pausada pela pessoa durante a aprovação.');
    }
    if (!abaInicial?.id) {
      throw new Error('Aba original indisponível após aprovação.');
    }
    let abaAtual;
    try {
      abaAtual = await chromeApi.tabs.get(abaInicial.id);
    } catch {
      abaAtual = null;
    }
    if (!abaAtual) {
      throw new Error('A aba alvo foi fechada durante a aprovação (abortado por segurança).');
    }

    const urlAntes = String(abaInicial.url || '').trim();
    const urlDepois = String(abaAtual.url || '').trim();
    if (!urlAntes || !urlDepois) {
      throw new Error('URL da aba ausente durante revalidação pós-aprovação.');
    }
    const origAntes = extrairOrigemEHost(urlAntes);
    const origDepois = extrairOrigemEHost(urlDepois);
    if (origAntes.origin !== origDepois.origin || origAntes.host !== origDepois.host) {
      throw new Error('A URL ou origem da aba mudou durante a aprovação (abortado por segurança).');
    }
    if (origDepois.origin === 'null' && urlDepois !== 'about:blank') {
      throw new Error('Origem opaca não permitida após aprovação.');
    }

    if (
      origDepois.host &&
      cfgAtual.dominios_bloqueados.length > 0 &&
      hostCasaComDominios(origDepois.host, cfgAtual.dominios_bloqueados)
    ) {
      throw new Error(`Domínio bloqueado pelas configurações da pessoa: ${origDepois.host}`);
    }

    if (cfgAtual.modo === 'grupo') {
      const estadoAtual = await armazenamento.lerEstadoSessao();
      const grupoId = estadoAtual.grupo_id;
      if (typeof grupoId !== 'number' || abaAtual.groupId !== grupoId) {
        throw new Error(`Modo grupo ativo: a aba deixou o grupo roxo ${PRODUTO} durante a aprovação.`);
      }
    }

    if (opts.exigirMuse && !ehUrlMuse(urlDepois)) {
      throw new Error('A aba deixou https://muse.ai/* durante a aprovação (abortado por segurança).');
    }

    if (opts.bloquearAvaliarMensageiro) {
      const hostMens = hostEmMensageiroProtegido(origDepois.host, cfgAtual);
      if (hostMens) {
        throw new Error(
          `Executar JavaScript (avaliar) é bloqueado em mensageiros pessoais protegidos (${hostMens}). Use leitura (ler/print) ou peça ação humana (ajuda).`,
        );
      }
      if (ehUrlMuse(urlDepois)) {
        throw new Error('Executar JavaScript (avaliar) é bloqueado em https://muse.ai/*. Use a ação dedicada muse.');
      }
    }

    if (opts.exigirMensageiroSeNovo && !opts.aprovouMensageiro) {
      const hostMensNovo = hostEmMensageiroProtegido(origDepois.host, cfgAtual);
      if (hostMensNovo) {
        throw new Error(
          `A aba passou a exigir proteção de mensageiro (${hostMensNovo}) durante a aprovação.`,
        );
      }
    }

    return { aba: abaAtual, cfg: cfgAtual };
  }

  async function validarDestinoNavegacaoOuErro(urlCru, cfg) {
    const permitirRedePrivada = Boolean(cfg.permitir_rede_privada);
    const v = validarUrlNavegacao(urlCru, cfg.allowlist_transfer, { permitirRedePrivada });
    if (!v.ok) throw new Error(v.erro);
    if (cfg.dominios_bloqueados.length > 0 && hostCasaComDominios(v.host, cfg.dominios_bloqueados)) {
      throw new Error(`Domínio bloqueado pela pessoa: ${v.host}`);
    }
    const dnsRes = await validarDnsUrl(v.url, {
      allowlistTransfer: cfg.allowlist_transfer,
      permitirRedePrivada,
      resolverDns,
      fetchImpl,
    });
    if (!dnsRes.ok) throw new Error(dnsRes.erro);
    return { ...v, ips: dnsRes.ips, autorizadoAllowlist: dnsRes.autorizadoAllowlist };
  }

  async function prepararMonitorCdpNavegacao(tabId, cfg) {
    const monitor = {
      allowlistTransfer: cfg.allowlist_transfer || [],
      dominiosBloqueados: cfg.dominios_bloqueados || [],
      permitirRedePrivada: Boolean(cfg.permitir_rede_privada),
      violacao: null,
    };
    monitoramentoNavegacao.set(tabId, monitor);
    if (cfg.usar_debugger && chromeApi?.debugger?.sendCommand && (await anexarDebugger(tabId, cfg))) {
      await chromeApi.debugger.sendCommand({ tabId }, 'Network.enable', {}).catch(() => {});
    }
    return monitor;
  }

  function ipBloqueadoPorSsrfCdp(ip, urlStr, monitor) {
    if (!ip || !ehIpPrivadoOuReservado(ip)) return false;
    if (urlAutorizadaNaAllowlist(urlStr, monitor.allowlistTransfer)) return false;
    if (monitor.permitirRedePrivada && ehIpRedeLocalPermitida(ip)) return false;
    return true;
  }

  function urlAutorizadaNaAllowlist(urlStr, allowlistTransfer) {
    try {
      return urlCasaAllowlistTransfer(new URL(urlStr), allowlistTransfer);
    } catch {
      return false;
    }
  }

  function ehUrlInternaSemRede(urlStr) {
    return urlStr === 'about:blank' || urlStr.startsWith('data:') || urlStr.startsWith('blob:');
  }

  function verificarEventoSsrfCdp(tabId, method, params, monitor) {
    if (!monitor || monitor.violacao) return;
    let violacao = null;
    const opcNav = { permitirRedePrivada: Boolean(monitor.permitirRedePrivada) };

    if (method === 'Network.requestWillBeSent') {
      const redir = params?.redirectResponse;
      if (redir) {
        const ipRedir = String(redir.remoteIPAddress || '').trim();
        if (ipBloqueadoPorSsrfCdp(ipRedir, redir.url || '', monitor)) {
          violacao = `Destino privado, loopback ou interno bloqueado pela política R12 (CDP remoteIPAddress: ${ipRedir}).`;
        }
      }
      const reqUrl = String(params?.request?.url || '').trim();
      if (!violacao && reqUrl && !ehUrlInternaSemRede(reqUrl) && (redir || params?.type === 'Document')) {
        const vReq = validarUrlNavegacao(reqUrl, monitor.allowlistTransfer, opcNav);
        if (!vReq.ok) {
          violacao = redir ? `Redirecionamento bloqueado pela política R12: ${vReq.erro}` : vReq.erro;
        } else if (monitor.dominiosBloqueados.length > 0 && hostCasaComDominios(vReq.host, monitor.dominiosBloqueados)) {
          violacao = `Domínio bloqueado pela pessoa: ${vReq.host}`;
        }
      }
    } else if (method === 'Network.responseReceived') {
      const resp = params?.response || {};
      const respUrl = String(resp.url || '').trim();
      const ipResp = String(resp.remoteIPAddress || '').trim();
      if (ipBloqueadoPorSsrfCdp(ipResp, respUrl, monitor)) {
        violacao = `Destino privado, loopback ou interno bloqueado pela política R12 (CDP remoteIPAddress: ${ipResp}).`;
      } else if (params?.type === 'Document' && respUrl && !ehUrlInternaSemRede(respUrl)) {
        const vResp = validarUrlNavegacao(respUrl, monitor.allowlistTransfer, opcNav);
        if (!vResp.ok) {
          violacao = vResp.erro;
        }
      }
    }

    if (violacao) {
      monitor.violacao = violacao;
      violacoesSsrfAba.set(tabId, violacao);
      chromeApi?.debugger?.sendCommand?.({ tabId }, 'Page.stopLoading', {}).catch(() => {});
      chromeApi?.tabs?.update?.(tabId, { url: 'about:blank' }).catch(() => {});
    }
  }

  /**
   * Baixa o arquivo em `transferir_arquivo` com `redirect: 'manual'` em laço (teto de 5 saltos),
   * validando DNS inicial e cada `Location` de `3xx` com `validarUrlTransferencia` + DNS.
   * Em Chromium real, `opaqueredirect` (3xx sem acesso a Location) falha fechado.
   */
  async function buscarArquivoTransferenciaSeguro(urlInicial, allowlistTransfer, signal) {
    const dnsInicial = await validarDnsUrl(urlInicial, { allowlistTransfer, resolverDns, fetchImpl });
    if (!dnsInicial.ok) {
      throw new Error(dnsInicial.erro);
    }

    let urlAtual = dnsInicial.url;
    for (let salto = 0; salto <= MAX_SALTOS_REDIRECT; salto++) {
      let resp;
      try {
        resp = await fetchImpl(urlAtual, {
          method: 'GET',
          credentials: 'omit',
          redirect: 'manual',
          signal,
        });
      } catch (err) {
        if (err?.name === 'AbortError' || signal?.aborted) {
          throw new Error('Tempo esgotado ao baixar arquivo em transferir_arquivo.');
        }
        throw new Error(
          'Redirecionamento bloqueado ou falha de rede em transferir_arquivo: informe a URL final autorizada em allowlist_transfer.',
        );
      }

      if (resp.type === 'opaqueredirect' || resp.redirected) {
        throw new Error(
          'Redirecionamento bloqueado em transferir_arquivo: informe a URL final autorizada em allowlist_transfer.',
        );
      }

      if (resp.status >= 300 && resp.status < 400) {
        if (salto >= MAX_SALTOS_REDIRECT) {
          throw new Error('Redirecionamento bloqueado em transferir_arquivo: limite de saltos excedido.');
        }
        const loc = resp.headers?.get?.('location');
        if (!loc) {
          throw new Error('Redirecionamento bloqueado em transferir_arquivo: cabeçalho Location ausente.');
        }
        let proxUrl;
        try {
          proxUrl = new URL(loc, urlAtual).toString();
        } catch {
          throw new Error('Redirecionamento bloqueado em transferir_arquivo: URL de destino inválida.');
        }
        const vProx = validarUrlTransferencia(proxUrl, allowlistTransfer);
        if (!vProx.ok) {
          throw new Error(`Redirecionamento bloqueado em transferir_arquivo: ${vProx.erro}`);
        }
        const dnsProx = await validarDnsUrl(vProx.url, { allowlistTransfer, resolverDns, fetchImpl });
        if (!dnsProx.ok) {
          throw new Error(`Redirecionamento bloqueado em transferir_arquivo: ${dnsProx.erro}`);
        }
        urlAtual = dnsProx.url;
        continue;
      }

      let urlFinal = urlAtual;
      if (resp.url) {
        const vFinal = validarUrlTransferencia(resp.url, allowlistTransfer);
        if (!vFinal.ok) {
          throw new Error(`Destino final bloqueado em transferir_arquivo: ${vFinal.erro}`);
        }
        const dnsFinal = await validarDnsUrl(vFinal.url, { allowlistTransfer, resolverDns, fetchImpl });
        if (!dnsFinal.ok) {
          throw new Error(`Destino final bloqueado em transferir_arquivo: ${dnsFinal.erro}`);
        }
        urlFinal = dnsFinal.url;
      }

      return { resp, urlFinal };
    }

    throw new Error('Redirecionamento bloqueado em transferir_arquivo: limite de saltos excedido.');
  }

  async function lerCorpoComTeto(resp, maxBytes = MAX_TRANSFER_BYTES) {
    const contentLength = Number(resp.headers?.get?.('content-length') || 0);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      await resp.body?.cancel?.().catch(() => {});
      throw new Error('Arquivo excede o teto de download (25 MiB).');
    }
    if (resp.body && typeof resp.body.getReader === 'function') {
      const reader = resp.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || !value.byteLength) continue;
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new Error('Arquivo excede o teto de download (25 MiB).');
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock?.();
      }
      const out = new Uint8Array(total);
      let pos = 0;
      for (const ch of chunks) {
        out.set(ch, pos);
        pos += ch.byteLength;
      }
      return out.buffer;
    }
    const buf = await resp.arrayBuffer();
    if (buf.byteLength > maxBytes) {
      throw new Error('Arquivo excede o teto de download (25 MiB).');
    }
    return buf;
  }

  /**
   * Baixa em passo único via `GET` (`credentials: 'omit'`, `redirect: 'manual'`) validando
   * cada salto e `resp.url` contra SSRF, `dominios_bloqueados`, modo grupo, mensageiros
   * protegidos e `perguntar_dominio_novo` antes de entregar `data:` URL ao `chrome.downloads`.
   */
  async function baixarArquivoSeguroPassoUnico(urlInicial, cfgInicial, params, contexto, estadoAprov) {
    let cfgAtual = cfgInicial;
    const validarAlvoHop = async (urlCru, prefixoErro) => {
      const permitirRedePrivada = Boolean(cfgAtual.permitir_rede_privada);
      const vHop = validarUrlNavegacao(urlCru, cfgAtual.allowlist_transfer, { permitirRedePrivada });
      if (!vHop.ok) {
        throw new Error(`${prefixoErro}: ${vHop.erro}`);
      }
      if (cfgAtual.dominios_bloqueados.length > 0 && hostCasaComDominios(vHop.host, cfgAtual.dominios_bloqueados)) {
        throw new Error(`${prefixoErro}: domínio bloqueado (${vHop.host}).`);
      }
      if (cfgAtual.modo === 'grupo') {
        const hostsGrupo = await obterHostsExatosDoGrupoRoxo(cfgAtual);
        const hostHop = normalizarDominio(vHop.host);
        if (hostsGrupo.size === 0 || !hostHop || !hostsGrupo.has(hostHop)) {
          throw new Error(`${prefixoErro}: "${vHop.host}" fora do host exato das abas do grupo roxo ${PRODUTO}.`);
        }
      }
      const dnsHop = await validarDnsUrl(vHop.url, {
        allowlistTransfer: cfgAtual.allowlist_transfer,
        permitirRedePrivada,
        resolverDns,
        fetchImpl,
      });
      if (!dnsHop.ok) {
        throw new Error(`${prefixoErro}: ${dnsHop.erro}`);
      }
      const mensHop = hostEmMensageiroProtegido(vHop.host, cfgAtual);
      if (mensHop && !estadoAprov.mensageirosAprovados.has(mensHop)) {
        if (
          await verificarAprovacaoMensageiroProtegido(
            'baixar',
            vHop.host,
            { ...params, url: dnsHop.url },
            contexto,
            cfgAtual,
            estadoAprov.obterPrazoRestante(),
            estadoAprov.obterDecorridoMs(),
          )
        ) {
          estadoAprov.marcarAprovacao();
        }
        estadoAprov.mensageirosAprovados.add(mensHop);
      }
      if (vHop.dominioRaiz && !estadoAprov.dominiosAprovados.has(vHop.dominioRaiz)) {
        if (
          await verificarDominioNovoSeNecessario(
            vHop.dominioRaiz,
            'baixar',
            contexto,
            cfgAtual,
            estadoAprov.obterPrazoRestante(),
            estadoAprov.obterDecorridoMs(),
          )
        ) {
          estadoAprov.marcarAprovacao();
          cfgAtual = await armazenamento.lerConfig();
          if (cfgAtual.pausada) {
            throw new Error('Extensão pausada pela pessoa.');
          }
        }
        estadoAprov.dominiosAprovados.add(vHop.dominioRaiz);
      }
      return dnsHop.url;
    };

    let urlAtual = urlInicial;
    for (let salto = 0; salto <= MAX_SALTOS_REDIRECT; salto++) {
      const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
      const timer = ctrl ? setTimeout(() => ctrl.abort(), TIMEOUT_TRANSFER_MS) : null;
      let resp;
      try {
        resp = await fetchImpl(urlAtual, {
          method: 'GET',
          credentials: 'omit',
          redirect: 'manual',
          signal: ctrl?.signal,
        });
      } catch (err) {
        if (err?.name === 'AbortError' || ctrl?.signal?.aborted) {
          throw new Error('Tempo esgotado ao baixar arquivo em baixar.');
        }
        throw new Error(`Falha de rede ao baixar arquivo: ${err?.message || 'erro desconhecido'}`);
      } finally {
        if (timer) clearTimeout(timer);
      }

      if (resp.type === 'opaqueredirect' || resp.redirected) {
        await resp.body?.cancel?.().catch(() => {});
        throw new Error('Redirecionamento bloqueado em baixar: não foi possível inspecionar o destino.');
      }

      if (resp.status >= 300 && resp.status < 400) {
        await resp.body?.cancel?.().catch(() => {});
        if (salto >= MAX_SALTOS_REDIRECT) {
          throw new Error('Redirecionamento bloqueado em baixar: limite de saltos excedido.');
        }
        const loc = resp.headers?.get?.('location');
        if (!loc) {
          throw new Error('Redirecionamento bloqueado em baixar: cabeçalho Location ausente.');
        }
        let proxUrl;
        try {
          proxUrl = new URL(loc, urlAtual).toString();
        } catch {
          throw new Error('Redirecionamento bloqueado em baixar: URL de destino inválida.');
        }
        cfgAtual = await armazenamento.lerConfig();
        if (cfgAtual.pausada) {
          throw new Error('Extensão pausada pela pessoa.');
        }
        urlAtual = await validarAlvoHop(proxUrl, 'Redirecionamento bloqueado em baixar');
        continue;
      }

      let urlFinalValidada = urlAtual;
      if (resp.url) {
        cfgAtual = await armazenamento.lerConfig();
        if (cfgAtual.pausada) {
          await resp.body?.cancel?.().catch(() => {});
          throw new Error('Extensão pausada pela pessoa.');
        }
        urlFinalValidada = await validarAlvoHop(resp.url, 'Destino final bloqueado em baixar');
      }

      if (!resp.ok) {
        await resp.body?.cancel?.().catch(() => {});
        throw new Error(`Falha ao baixar arquivo (HTTP ${resp.status}).`);
      }

      const buf = await lerCorpoComTeto(resp, MAX_TRANSFER_BYTES);
      const mimeBruto = String(resp.headers?.get?.('content-type') || 'application/octet-stream').split(';')[0].trim();
      const mime = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i.test(mimeBruto)
        ? mimeBruto
        : 'application/octet-stream';
      const b64 = arrayBufferParaBase64(buf);
      return { urlFinalValidada, dataUrl: `data:${mime};base64,${b64}` };
    }

    throw new Error('Redirecionamento bloqueado em baixar: limite de saltos excedido.');
  }

  async function capturarImagemAba(aba, params, cfg) {
    const tabId = aba.id;
    const paginaInteira = Boolean(params?.pagina_inteira || params?.fullPage);

    const tentarCaptura = async () => {
      // 1. Preferência: CDP Page.captureScreenshot (funciona inclusive em aba 2º plano ativa: false)
      if (cfg.usar_debugger && chromeApi?.debugger?.sendCommand && (await anexarDebugger(tabId, cfg))) {
        const opcoesPng = { format: 'png', captureBeyondViewport: paginaInteira };
        const resPng = await chromeApi.debugger.sendCommand({ tabId }, 'Page.captureScreenshot', opcoesPng);
        if (resPng?.data) {
          const dataUrlPng = `data:image/png;base64,${resPng.data}`;
          const bytesPng = estimarBytesImagemBase64(dataUrlPng);
          if (bytesPng <= MAX_PRINT_BYTES) {
            return { imagemBase64: dataUrlPng, formato: 'png', bytes: bytesPng };
          }
        }
        // Recua para JPEG com qualidade progressiva para respeitar estritamente <= 4 MiB
        for (const quality of [80, 62, 45]) {
          const resJpg = await chromeApi.debugger.sendCommand({ tabId }, 'Page.captureScreenshot', {
            format: 'jpeg',
            quality,
            captureBeyondViewport: paginaInteira,
          });
          if (resJpg?.data) {
            const dataUrlJpg = `data:image/jpeg;base64,${resJpg.data}`;
            const bytesJpg = estimarBytesImagemBase64(dataUrlJpg);
            if (bytesJpg <= MAX_PRINT_BYTES) {
              return { imagemBase64: dataUrlJpg, formato: 'jpeg', bytes: bytesJpg };
            }
          }
        }
        throw new Error('Print da aba excedeu o limite máximo de 4 MiB.');
      }

      // 2. Fallback: chrome.tabs.captureVisibleTab
      if (chromeApi?.tabs?.captureVisibleTab) {
        const dataUrlPng = await chromeApi.tabs.captureVisibleTab(aba.windowId, { format: 'png' });
        const bytesPng = estimarBytesImagemBase64(dataUrlPng);
        if (bytesPng <= MAX_PRINT_BYTES) {
          return { imagemBase64: dataUrlPng, formato: 'png', bytes: bytesPng };
        }
        const dataUrlJpg = await chromeApi.tabs.captureVisibleTab(aba.windowId, { format: 'jpeg', quality: 75 });
        const bytesJpg = estimarBytesImagemBase64(dataUrlJpg);
        if (bytesJpg <= MAX_PRINT_BYTES) {
          return { imagemBase64: dataUrlJpg, formato: 'jpeg', bytes: bytesJpg };
        }
        throw new Error('Print da aba excedeu o limite máximo de 4 MiB.');
      }

      throw new Error('API de captura de tela indisponível neste navegador.');
    };

    if (ocultarOverlayParaCaptura) {
      await ocultarOverlayParaCaptura(tabId, true);
    }
    try {
      return await tentarCaptura();
    } finally {
      if (ocultarOverlayParaCaptura) {
        await ocultarOverlayParaCaptura(tabId, false);
      }
    }
  }

  async function executarNaPagina(tabId, func, args = []) {
    if (!chromeApi?.scripting?.executeScript) {
      throw new Error('chrome.scripting indisponível.');
    }
    const res = await chromeApi.scripting.executeScript({
      target: { tabId },
      func,
      args,
    });
    return res?.[0]?.result;
  }

  async function executarNaPaginaMain(tabId, func, args = []) {
    if (!chromeApi?.scripting?.executeScript) {
      throw new Error('chrome.scripting indisponível.');
    }
    const res = await chromeApi.scripting.executeScript({
      target: { tabId },
      world: 'MAIN',
      func,
      args,
    });
    return res?.[0]?.result;
  }

  async function resolverAbaMuse(params, cfg, exigirExistente = true) {
    if (cfg.dominios_bloqueados.length > 0 && hostCasaComDominios(HOST_MUSE, cfg.dominios_bloqueados)) {
      throw new Error(`Domínio bloqueado pelas configurações da pessoa: ${HOST_MUSE}`);
    }
    const tabIdParam = extrairTabIdParam(params);
    const estado = await armazenamento.lerEstadoSessao();
    const grupoId = estado.grupo_id;

    let aba = null;
    if (tabIdParam !== null) {
      try {
        aba = await chromeApi.tabs.get(tabIdParam);
      } catch {
        aba = null;
      }
      if (aba && !ehUrlMuse(aba.url || '')) {
        throw new Error('A ação muse só opera abas em https://muse.ai/*.');
      }
      if (aba && cfg.modo === 'grupo' && (typeof grupoId !== 'number' || aba.groupId !== grupoId)) {
        throw new Error(`Modo grupo ativo: a aba Muse não pertence ao grupo roxo ${PRODUTO}.`);
      }
    } else {
      const visiveis = await listarAbasVisiveis(cfg);
      const abasMuse = visiveis.filter((t) => ehUrlMuse(t.url || ''));
      aba = abasMuse.find((t) => t.active) || abasMuse[0] || null;
    }

    if (!aba) {
      if (exigirExistente) {
        throw new Error('Nenhuma aba https://muse.ai aberta. Use operacao: "abrir" para iniciar a Meta Muse AI.');
      }
      return null;
    }
    return aba;
  }

  async function garantirPonteMuseMain(tabId, forcarCota = false) {
    try {
      return await executarNaPaginaMain(tabId, fnMuseInstalarPonteMain, [Boolean(forcarCota)]);
    } catch {
      return null;
    }
  }

  async function verificarAprovacaoCartaoMuse(cartao, classificacao, contexto, cfg, prazoRestanteMs, decorridoMs) {
    if (!solicitarAprovacao) {
      throw new Error('Canal de aprovação humana indisponível no Side Panel para confirmar ação na Meta Muse AI.');
    }
    const resumoCurto = `${cartao.titulo}${cartao.botao_primario ? ` (${cartao.botao_primario})` : ''}`.slice(0, 140);
    const contextoCartao = [
      `Risco: ${classificacao}`,
      cartao.texto ? cartao.texto.slice(0, 220) : '',
      contexto ? `Pedido: ${contexto}` : '',
    ]
      .filter(Boolean)
      .join(' · ')
      .slice(0, 420);

    const decisao = await solicitarAprovacao({
      tipo: 'muse_aprovacao',
      acao: 'muse:aprovar',
      dominio: HOST_MUSE,
      resumo: resumoCurto,
      contexto: contextoCartao,
      prazo_restante_ms: prazoRestanteMs,
      decorrido_ms: decorridoMs,
    });
    if (decisao?.expirado) {
      throw new Error('Aprovação expirada por tempo limite para o cartão da Meta Muse AI.');
    }
    if (decisao?.cancelado) {
      throw new Error('Aprovação cancelada ao pausar ou parar a extensão.');
    }
    if (!decisao || decisao.decisao === 'negar') {
      throw new Error('Aprovação do cartão na Meta Muse AI negada pela pessoa.');
    }
    return true;
  }

  const avisarOverlayExecutando = async (tabId, acaoNome, paramsAcao, contextoAcao) => {
    if (!tabId || !notificarOverlay) return;
    const desc = descreverAcaoOverlay({
      acao: acaoNome,
      params: paramsAcao,
      contexto: contextoAcao,
      fase: 'executando',
    });
    await notificarOverlay(tabId, {
      estado: 'executando',
      acao: acaoNome,
      titulo: desc.titulo,
      contexto: desc.subtitulo,
      detalhe: desc.detalhe,
    });
  };

  /** Despacha um comando da lista fechada de 25 ações (`ACOES_CHROME`). */
  async function executarComando(cmd) {
    const acao = String(cmd?.acao || '').trim();
    const params = cmd?.parametros && typeof cmd.parametros === 'object' ? cmd.parametros : {};
    const contexto = String(cmd?.contexto || '').trim();

    if (!ACOES_CHROME.includes(acao)) {
      return { ok: false, dados: {}, erro: `Ação de Chrome não reconhecida: "${acao}".` };
    }

    let cfg = await armazenamento.lerConfig();
    if (cfg.pausada && acao !== 'estado') {
      return { ok: false, dados: {}, erro: 'Extensão pausada pela pessoa.' };
    }

    // Consome apenas o prazo restante confiável de topo do servidor (nunca `params.prazo_ms` do agente).
    const prazoRestanteBruto =
      typeof cmd?.prazo_restante_ms === 'number'
        ? cmd.prazo_restante_ms
        : typeof cmd?.prazoRestanteMs === 'number'
          ? cmd.prazoRestanteMs
          : null;
    const prazoRestanteInicial =
      prazoRestanteBruto !== null && Number.isFinite(prazoRestanteBruto) ? prazoRestanteBruto : null;
    const inicioExecucaoMs = Date.now();
    let houveAprovacao = false;
    const marcarAprovacao = () => {
      houveAprovacao = true;
    };
    const obterDecorridoMs = () => (houveAprovacao ? Math.max(0, Date.now() - inicioExecucaoMs) : 0);
    const obterPrazoRestante = () => {
      if (prazoRestanteInicial === null) return null;
      if (!houveAprovacao) return prazoRestanteInicial;
      return Math.max(0, prazoRestanteInicial - obterDecorridoMs());
    };

    const exigirAprovacaoERevalidar = async (acaoAprov, abaIni, optsAprov = {}) => {
      let esperou = false;
      let aprovouMens = false;
      if (
        optsAprov.verificarMensageiro !== false &&
        (await verificarAprovacaoMensageiroProtegido(
          acaoAprov,
          extrairHost(abaIni.url || ''),
          params,
          contexto,
          cfg,
          obterPrazoRestante(),
          obterDecorridoMs(),
        ))
      ) {
        marcarAprovacao();
        esperou = true;
        aprovouMens = true;
      }
      if (
        !aprovouMens &&
        optsAprov.verificarModoAprovar !== false &&
        (await verificarAprovacaoModoAprovar(
          acaoAprov,
          params,
          contexto,
          cfg,
          obterPrazoRestante(),
          obterDecorridoMs(),
          extrairHost(abaIni.url || ''),
        ))
      ) {
        marcarAprovacao();
        esperou = true;
      }
      if (!esperou) return abaIni;
      const reval = await revalidarAbaAposAprovacao(abaIni, cfg, {
        ...(optsAprov.optsRevalidacao || {}),
        aprovouMensageiro: aprovouMens,
        exigirMensageiroSeNovo: optsAprov.verificarMensageiro !== false && !aprovouMens,
      });
      cfg = reval.cfg;
      return reval.aba;
    };

    try {
      // Ações ligadas a uma aba deferem `modo: aprovar` para resolver a aba antes do cartão
      // e revalidar origem/host/bloqueio/grupo após a espera da aprovação humana (anti-TOCTOU).
      const acoesDeferidas = new Set([
        'navegar',
        'ativar_aba',
        'fechar_aba',
        'clicar',
        'digitar',
        'preencher',
        'preencher_cofre',
        'selecionar',
        'tecla',
        'rolar',
        'avaliar',
        'transferir_arquivo',
        'baixar',
        'muse',
      ]);
      const deferirModoAprovar =
        acoesDeferidas.has(acao) ||
        (cfg.modo === 'aprovar' &&
          Array.isArray(cfg.mensageiros_protegidos) &&
          cfg.mensageiros_protegidos.length > 0 &&
          acao === 'cookies' &&
          params?.apenasMetadados === false);
      if (
        !deferirModoAprovar &&
        (await verificarAprovacaoModoAprovar(acao, params, contexto, cfg, obterPrazoRestante(), obterDecorridoMs()))
      ) {
        houveAprovacao = true;
      }

      switch (acao) {
        case 'estado': {
          const estado = await armazenamento.lerEstadoSessao();
          const abas = await listarAbasVisiveis(cfg);
          const ativa = abas.find((a) => a.active) || abas[0] || null;
          return {
            ok: true,
            dados: {
              versao: VERSAO_EXTENSAO,
              modo: cfg.modo,
              acesso_total: ehAcessoTotal(cfg),
              pausada: cfg.pausada,
              conectada: estado.estado_conexao === 'conectado',
              grupo_id: estado.grupo_id,
              abas_total: abas.length,
              aba_ativa: ativa ? { id: ativa.id, titulo: ativa.title || '', url: ativa.url || '' } : null,
              allowlist_transfer: [...cfg.allowlist_transfer],
              permitir_rede_privada: Boolean(cfg.permitir_rede_privada),
              mensageiros_protegidos: [...(cfg.mensageiros_protegidos || [])],
              muse_aprovacao: ehAcessoTotal(cfg) ? 'tudo' : normalizarPoliticaAprovacaoMuse(cfg.muse_aprovacao),
              muse_auto_aprovar: Boolean(ehAcessoTotal(cfg) || cfg.muse_auto_aprovar),
              muse_expandir_pendentes: Boolean(ehAcessoTotal(cfg) || cfg.muse_expandir_pendentes),
              muse_preferir_sempre_permitir: Boolean(cfg.muse_preferir_sempre_permitir),
              perguntar_dominio_novo: ehAcessoTotal(cfg) ? false : cfg.perguntar_dominio_novo,
            },
          };
        }

        case 'ajuda': {
          const motivo = String(params.motivo || 'Preciso da sua ajuda nesta aba.').trim().slice(0, 500);
          const aba = await resolverAbaAlvo(params, cfg, false);
          const tabId = aba?.id ?? extrairTabIdParam(params);
          const agoraAjuda = Date.now();
          await armazenamento.salvarEstadoSessao({
            ajuda: { motivo, tab_id: tabId, em: agoraAjuda },
          });
          if (aba && !aba.active && chromeApi?.tabs?.update) {
            await chromeApi.tabs.update(aba.id, { active: true }).catch(() => {});
          }
          if (tabId && notificarOverlay) {
            const desc = descreverAcaoOverlay({
              acao: 'ajuda',
              params: { motivo },
              contexto: motivo,
              fase: 'ajuda',
            });
            await notificarOverlay(tabId, {
              estado: 'ajuda',
              acao: 'ajuda',
              titulo: desc.titulo,
              contexto: desc.subtitulo,
              detalhe: desc.detalhe,
            });
          }
          return {
            ok: true,
            dados: { ajuda: true, tab_id: tabId, motivo },
          };
        }

        case 'listar_abas': {
          const estado = await armazenamento.lerEstadoSessao();
          const abas = await listarAbasVisiveis(cfg);
          return {
            ok: true,
            dados: {
              grupo_id: estado.grupo_id,
              abas: abas.map((t) => ({
                id: t.id,
                titulo: String(t.title || '').slice(0, 240),
                url: String(t.url || '').slice(0, 2048),
                ativa: Boolean(t.active),
                no_grupo: typeof estado.grupo_id === 'number' && t.groupId === estado.grupo_id,
                janela_id: t.windowId ?? null,
              })),
            },
          };
        }

        case 'abrir': {
          const urlCru = String(params.url || '').trim();
          let urlFinal = 'about:blank';
          if (urlCru) {
            const v = await validarDestinoNavegacaoOuErro(urlCru, cfg);
            if (
              await verificarDominioNovoSeNecessario(
                v.dominioRaiz,
                'abrir',
                contexto,
                cfg,
                obterPrazoRestante(),
                obterDecorridoMs(),
              )
            ) {
              houveAprovacao = true;
            }
            urlFinal = v.url;
          }
          // Padrão seguro C7-20.3: abertura em 2º plano sem roubar foco (`ativa: false`).
          const ativa = params.ativa === true;
          const criada = await chromeApi.tabs.create({ url: 'about:blank', active: ativa });
          const grupoId = await garantirGrupoRoxo(criada.id);
          let focoEmulado = false;
          if (!ativa) {
            focoEmulado = await aplicarFocoEmuladoSegundoPlano(criada.id, cfg);
          }

          let abaFinal = criada;
          if (urlFinal !== 'about:blank') {
            const monitor = await prepararMonitorCdpNavegacao(criada.id, cfg);
            abaFinal = (await chromeApi.tabs.update(criada.id, { url: urlFinal })) || criada;
            await Promise.resolve();
            if (params.aguardar === true) {
              abaFinal = (await aguardarAbaCompleta(criada.id)) || abaFinal;
            }
            if (monitor.violacao) {
              monitoramentoNavegacao.delete(criada.id);
              await desanexarDebugger(criada.id);
              await chromeApi.tabs.remove(criada.id).catch(() => {});
              throw new Error(monitor.violacao);
            }
          }

          await avisarOverlayExecutando(criada.id, 'abrir', { ...params, url: urlFinal }, contexto);
          return {
            ok: true,
            dados: {
              tab_id: criada.id,
              titulo: String(abaFinal.title || criada.title || ''),
              url: String(abaFinal.url || urlFinal),
              ativa,
              grupo_id: grupoId,
              foco_emulado: focoEmulado,
            },
          };
        }

        case 'navegar': {
          const v = await validarDestinoNavegacaoOuErro(params.url, cfg);
          let aba = await resolverAbaAlvo(params, cfg, true);
          let esperouNav = false;
          if (
            await verificarAprovacaoModoAprovar(
              'navegar',
              params,
              contexto,
              cfg,
              obterPrazoRestante(),
              obterDecorridoMs(),
              v.host,
            )
          ) {
            houveAprovacao = true;
            esperouNav = true;
          }
          if (
            await verificarDominioNovoSeNecessario(
              v.dominioRaiz,
              'navegar',
              contexto,
              cfg,
              obterPrazoRestante(),
              obterDecorridoMs(),
            )
          ) {
            houveAprovacao = true;
            esperouNav = true;
          }
          if (esperouNav) {
            const reval = await revalidarAbaAposAprovacao(aba, cfg, { aprovouMensageiro: true });
            aba = reval.aba;
            cfg = reval.cfg;
          }
          violacoesSsrfAba.delete(aba.id);
          const grupoId = await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, 'navegar', { ...params, url: v.url }, contexto);
          const monitor = await prepararMonitorCdpNavegacao(aba.id, cfg);
          let atualizada = await chromeApi.tabs.update(aba.id, { url: v.url });
          await Promise.resolve();
          if (params.aguardar === true) {
            atualizada = (await aguardarAbaCompleta(aba.id)) || atualizada;
          }
          if (monitor.violacao) {
            monitoramentoNavegacao.delete(aba.id);
            await chromeApi.tabs.update(aba.id, { url: 'about:blank' }).catch(() => {});
            throw new Error(monitor.violacao);
          }
          await avisarOverlayExecutando(aba.id, 'navegar', { ...params, url: v.url }, contexto);
          return {
            ok: true,
            dados: {
              tab_id: aba.id,
              titulo: String(atualizada?.title || aba.title || ''),
              url: String(atualizada?.url || v.url),
              grupo_id: grupoId,
            },
          };
        }

        case 'ativar_aba': {
          let aba = await resolverAbaAlvo(params, cfg, true);
          aba = await exigirAprovacaoERevalidar('ativar_aba', aba, { verificarMensageiro: false });
          if (params.apenas_se_necessario === true && !aba.active) {
            const emulado = await aplicarFocoEmuladoSegundoPlano(aba.id, cfg);
            if (emulado) {
              return {
                ok: true,
                dados: {
                  tab_id: aba.id,
                  titulo: String(aba.title || ''),
                  url: String(aba.url || ''),
                  foco_emulado: true,
                  ativada_no_chrome: false,
                },
              };
            }
          }
          if (!aba.active) {
            await chromeApi.tabs.update(aba.id, { active: true });
          }
          if (params.focar_janela === true && aba.windowId !== undefined && chromeApi.windows?.update) {
            await chromeApi.windows.update(aba.windowId, { focused: true });
          }
          return {
            ok: true,
            dados: { tab_id: aba.id, titulo: String(aba.title || ''), url: String(aba.url || '') },
          };
        }

        case 'fechar_aba': {
          let aba = await resolverAbaAlvo(params, cfg, true);
          aba = await exigirAprovacaoERevalidar('fechar_aba', aba, { verificarMensageiro: false });
          await desanexarDebugger(aba.id);
          monitoramentoNavegacao.delete(aba.id);
          violacoesSsrfAba.delete(aba.id);
          buffers.rede.delete(aba.id);
          buffers.console.delete(aba.id);
          await chromeApi.tabs.remove(aba.id);
          return { ok: true, dados: { fechada: true, tab_id: aba.id } };
        }

        case 'ler': {
          const aba = await resolverAbaAlvo(params, cfg, true);
          const violacaoPrevia = violacoesSsrfAba.get(aba.id);
          if (violacaoPrevia) {
            throw new Error(violacaoPrevia);
          }
          const abaAtualizada = chromeApi?.tabs?.get ? await chromeApi.tabs.get(aba.id).catch(() => aba) : aba;
          const urlAtual = String(abaAtualizada?.url || aba.url || '').trim();
          if (urlAtual && urlAtual !== 'about:blank') {
            await validarDestinoNavegacaoOuErro(urlAtual, cfg);
          }
          await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, 'ler', params, contexto);
          const maxChars = params.max_chars ?? params.maxChars ?? 18_000;
          const dados = await executarNaPagina(aba.id, fnLerPagina, [maxChars]);
          const urlExtraida = String(dados?.url || '').trim();
          if (urlExtraida && urlExtraida !== 'about:blank' && urlExtraida !== urlAtual) {
            await validarDestinoNavegacaoOuErro(urlExtraida, cfg);
          }
          return { ok: true, dados: { tab_id: aba.id, ...(dados || {}) } };
        }

        case 'capturar':
        case 'print': {
          const aba = await resolverAbaAlvo(params, cfg, true);
          await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, acao, params, contexto);
          const cap = await capturarImagemAba(aba, params, cfg);
          return {
            ok: true,
            dados: {
              tab_id: aba.id,
              acao,
              formato: cap.formato,
              bytes: cap.bytes,
              url: String(aba.url || ''),
              titulo: String(aba.title || ''),
            },
            imagemBase64: cap.imagemBase64,
          };
        }

        case 'clicar': {
          let aba = await resolverAbaAlvo(params, cfg, true);
          garantirNaoAlvoAprovacaoMuseParams(aba, params);
          aba = await exigirAprovacaoERevalidar('clicar', aba);
          garantirNaoAlvoAprovacaoMuseParams(aba, params);
          await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, 'clicar', params, contexto);
          const seletor = params.seletor ?? params.selector ?? '';
          const textoAlvo = params.texto ?? params.text ?? '';
          const xParam = typeof params.x === 'number' ? params.x : null;
          const yParam = typeof params.y === 'number' ? params.y : null;
          const arrastarObj =
            params.arrastar_para && typeof params.arrastar_para.x === 'number' && typeof params.arrastar_para.y === 'number'
              ? { x: params.arrastar_para.x, y: params.arrastar_para.y }
              : typeof params.para_x === 'number' && typeof params.para_y === 'number'
                ? { x: params.para_x, y: params.para_y }
                : null;
          const usarReal = params.real !== false && cfg.usar_debugger && Boolean(chromeApi?.debugger?.sendCommand);
          if (usarReal && (await anexarDebugger(aba.id, cfg))) {
            if (!aba.active) await aplicarFocoEmuladoSegundoPlano(aba.id, cfg);
            const alvo = await executarNaPagina(aba.id, fnLocalizarAlvo, [seletor, textoAlvo, xParam, yParam]);
            const caixa =
              alvo?.ok && alvo.caixa
                ? alvo.caixa
                : !seletor && !textoAlvo && xParam !== null && yParam !== null
                  ? { x: Math.round(xParam), y: Math.round(yParam) }
                  : null;
            if (caixa) {
              const info = await despacharMouseCdp(aba.id, {
                x: caixa.x,
                y: caixa.y,
                botao: params.botao ?? params.button ?? 'left',
                cliques: params.cliques,
                duplo: Boolean(params.duplo),
                mover: Boolean(params.mover),
                apenas_mover: Boolean(params.apenas_mover),
                arrastarPara: arrastarObj,
              });
              return {
                ok: true,
                dados: {
                  tab_id: aba.id,
                  clicado: !(params.mover || params.apenas_mover),
                  via: 'cdp',
                  confiavel: true,
                  tag: alvo?.tag || 'ponto',
                  texto: alvo?.texto || '',
                  caixa,
                  ...info,
                },
              };
            }
            if (alvo && !alvo.ok) {
              throw new Error(alvo.erro || 'Não foi possível localizar o alvo.');
            }
          }
          const res = await executarNaPagina(aba.id, fnDestacarEClicar, [
            seletor,
            textoAlvo,
            xParam,
            yParam,
          ]);
          if (!res?.ok) throw new Error(res?.erro || 'Não foi possível clicar no alvo.');
          return { ok: true, dados: { tab_id: aba.id, clicado: true, via: 'dom', confiavel: false, ...res } };
        }

        case 'digitar': {
          let aba = await resolverAbaAlvo(params, cfg, true);
          garantirNaoAlvoAprovacaoMuseParams(aba, params);
          aba = await exigirAprovacaoERevalidar('digitar', aba);
          garantirNaoAlvoAprovacaoMuseParams(aba, params);
          await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, 'digitar', params, contexto);
          const texto = String(params.texto ?? params.text ?? '');
          const seletor = params.seletor ?? params.selector ?? '';
          const limpar = Boolean(params.limpar);
          const enviar = Boolean(params.enviar);
          const usarReal = params.real !== false && cfg.usar_debugger && Boolean(chromeApi?.debugger?.sendCommand);
          if (usarReal && (await anexarDebugger(aba.id, cfg))) {
            if (!aba.active) await aplicarFocoEmuladoSegundoPlano(aba.id, cfg);
            const foco = await executarNaPagina(aba.id, fnFocarCampoParaDigitacao, [seletor]);
            if (foco?.ok) {
              if (foco.caixa && typeof foco.caixa.x === 'number' && typeof foco.caixa.y === 'number') {
                await despacharMouseCdp(aba.id, { x: foco.caixa.x, y: foco.caixa.y, cliques: 1 });
              }
              await digitarTextoCdpNaAba(aba.id, texto, {
                limpar,
                enviar,
                teclaATecla: Boolean(params.tecla_a_tecla),
                atrasoMs: params.atraso_ms,
              });
              return { ok: true, dados: { tab_id: aba.id, digitado: true, via: 'cdp', confiavel: true, tamanho: texto.length } };
            }
            if (foco && !foco.ok) {
              throw new Error(foco.erro || 'Não foi possível localizar o campo para digitar.');
            }
          }
          const res = await executarNaPagina(aba.id, fnDigitarOuPreencher, [
            [{ seletor, valor: texto }],
            limpar,
            enviar,
          ]);
          if (!res?.ok) throw new Error(res?.erro || 'Não foi possível digitar no campo.');
          return { ok: true, dados: { tab_id: aba.id, digitado: true, via: 'dom', confiavel: false, tamanho: texto.length } };
        }

        case 'preencher': {
          let aba = await resolverAbaAlvo(params, cfg, true);
          garantirNaoAlvoAprovacaoMuseParams(aba, params);
          aba = await exigirAprovacaoERevalidar('preencher', aba);
          garantirNaoAlvoAprovacaoMuseParams(aba, params);
          await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, 'preencher', params, contexto);
          const campos = Array.isArray(params.campos)
            ? params.campos.map((c) => ({
                seletor: c.seletor ?? c.selector ?? '',
                valor: c.valor ?? c.value ?? '',
              }))
            : [{ seletor: params.seletor ?? params.selector ?? '', valor: params.valor ?? params.value ?? '' }];
          const enviar = Boolean(params.enviar);
          const usarReal = params.real !== false && cfg.usar_debugger && Boolean(chromeApi?.debugger?.sendCommand);
          if (usarReal && (await anexarDebugger(aba.id, cfg))) {
            const primeiroFoco = await executarNaPagina(aba.id, fnFocarCampoParaDigitacao, [campos[0]?.seletor || '']);
            if (primeiroFoco) {
              if (!primeiroFoco.ok) {
                throw new Error(primeiroFoco.erro || 'Não foi possível localizar o campo.');
              }
              const preenchidos = [];
              for (let i = 0; i < campos.length; i++) {
                const item = campos[i];
                const foco = i === 0 ? primeiroFoco : await executarNaPagina(aba.id, fnFocarCampoParaDigitacao, [item.seletor]);
                if (!foco?.ok) {
                  throw new Error(foco?.erro || `Campo não encontrado: ${item.seletor || '(foco atual)'}`);
                }
                if (foco.caixa && typeof foco.caixa.x === 'number' && typeof foco.caixa.y === 'number') {
                  await despacharMouseCdp(aba.id, { x: foco.caixa.x, y: foco.caixa.y, cliques: 1 });
                }
                const val = String(item.valor ?? '');
                await digitarTextoCdpNaAba(aba.id, val, {
                  limpar: true,
                  enviar: enviar && i === campos.length - 1,
                });
                preenchidos.push({ seletor: item.seletor || 'ativo', tamanho: val.length });
              }
              return { ok: true, dados: { tab_id: aba.id, via: 'cdp', confiavel: true, preenchidos } };
            }
          }
          const res = await executarNaPagina(aba.id, fnDigitarOuPreencher, [campos, true, enviar]);
          if (!res?.ok) throw new Error(res?.erro || 'Não foi possível preencher os campos.');
          return { ok: true, dados: { tab_id: aba.id, via: 'dom', confiavel: false, preenchidos: res.preenchidos } };
        }

        case 'preencher_cofre': {
          const camposMapa = {};
          if (params.campos_cofre && typeof params.campos_cofre === 'object' && !Array.isArray(params.campos_cofre)) {
            for (const [k, v] of Object.entries(params.campos_cofre)) {
              if (typeof v === 'string' && v.length > 0) {
                camposMapa[String(k).trim().toLowerCase()] = v;
              }
            }
          }
          if (Object.keys(camposMapa).length === 0 && typeof params.valor_cofre === 'string' && params.valor_cofre.length > 0) {
            camposMapa.senha = params.valor_cofre;
          }
          const nomeChave = String(params.chave || '').trim();
          const origensPermitidas = normalizarListaOrigensCofre(params.origens_permitidas);
          if (Object.keys(camposMapa).length === 0) {
            throw new Error('Credencial do cofre ausente para preenchimento seguro.');
          }
          if (origensPermitidas.length === 0) {
            throw new Error('preencher_cofre exige origens_permitidas https:// válidas.');
          }
          let aba = await resolverAbaAlvo(params, cfg, true);
          const origemAntes = extrairOrigemHttps(aba?.url || '');
          if (!origemAntes || !origensPermitidas.includes(origemAntes)) {
            throw new Error(
              `Origem da aba (${origemAntes || 'não-https'}) não está autorizada nos alvos da chave ${nomeChave || 'do cofre'}.`,
            );
          }
          garantirNaoAlvoAprovacaoMuseParams(aba, params);
          aba = await exigirAprovacaoERevalidar('preencher_cofre', aba);
          // Reconfere origem da aba viva após aprovação para eliminar TOCTOU por navegação.
          const origemDepois = extrairOrigemHttps(aba?.url || '');
          if (!origemDepois || !origensPermitidas.includes(origemDepois)) {
            throw new Error(
              `A aba mudou para origem não autorizada (${origemDepois || 'não-https'}); preenchimento cancelado.`,
            );
          }
          garantirNaoAlvoAprovacaoMuseParams(aba, params);
          await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, 'preencher_cofre', { chave: nomeChave, campo: params.campo }, contexto);
          const campoPedido = String(params.campo || '').trim().toLowerCase();
          let ordem = [];
          if (campoPedido && campoPedido !== 'todos') {
            if (typeof camposMapa[campoPedido] === 'string' && camposMapa[campoPedido].length > 0) {
              ordem = [campoPedido];
            } else {
              throw new Error(`Campo "${campoPedido}" indisponível na credencial recebida do cofre.`);
            }
          } else {
            if (camposMapa.usuario) ordem.push('usuario');
            if (camposMapa.senha) ordem.push('senha');
            for (const k of Object.keys(camposMapa)) {
              if (!ordem.includes(k)) ordem.push(k);
            }
          }
          const seletorUsuario = String(params.seletor_usuario ?? params.selector_usuario ?? '').trim();
          const seletor = String(params.seletor ?? params.selector ?? '').trim();
          const enviar = Boolean(params.enviar);
          const unicoCampo = ordem.length === 1;
          const usarReal = params.real !== false && cfg.usar_debugger && Boolean(chromeApi?.debugger?.sendCommand);
          const cdpAtivo = usarReal && (await anexarDebugger(aba.id, cfg));
          if (cdpAtivo && !aba.active) {
            await aplicarFocoEmuladoSegundoPlano(aba.id, cfg);
          }

          const preenchidos = [];
          const naoEncontrados = [];
          let viaUsada = cdpAtivo ? 'cdp' : 'dom';
          let ultimoErro = '';

          for (let idx = 0; idx < ordem.length; idx += 1) {
            const nomeCampo = ordem[idx];
            const valorCampo = camposMapa[nomeCampo];
            const selCampo =
              nomeCampo === 'usuario'
                ? (seletorUsuario || (unicoCampo ? seletor : ''))
                : (nomeCampo === 'senha' || unicoCampo ? seletor : '');
            const isUltimo = idx === ordem.length - 1;
            const enviarAgora = enviar && isUltimo;

            const foco = await executarNaPagina(aba.id, fnFocarCampoLoginCofre, [
              nomeCampo,
              selCampo,
              unicoCampo,
            ]);
            if (!foco?.ok) {
              ultimoErro = foco?.erro || `Campo "${nomeCampo}" não encontrado.`;
              naoEncontrados.push(nomeCampo);
              continue;
            }
            if (cdpAtivo) {
              if (foco.caixa && typeof foco.caixa.x === 'number' && typeof foco.caixa.y === 'number') {
                await despacharMouseCdp(aba.id, { x: foco.caixa.x, y: foco.caixa.y, cliques: 1 });
              }
              await digitarTextoCdpNaAba(aba.id, valorCampo, { limpar: true, enviar: enviarAgora });
              preenchidos.push(nomeCampo);
            } else {
              viaUsada = 'dom';
              const res = await executarNaPagina(aba.id, fnDigitarOuPreencher, [
                [{ seletor: selCampo || '[data-orq-cofre-alvo="1"]', valor: valorCampo }],
                true,
                enviarAgora,
              ]);
              if (!res?.ok) {
                ultimoErro = res?.erro || `Não foi possível preencher o campo "${nomeCampo}".`;
                naoEncontrados.push(nomeCampo);
                continue;
              }
              preenchidos.push(nomeCampo);
            }
          }

          if (preenchidos.length === 0) {
            throw new Error(ultimoErro || 'Nenhum campo de login encontrado na aba.');
          }
          const dadosResp = {
            tab_id: aba.id,
            chave: nomeChave,
            origem: origemDepois,
            preenchido: true,
            campos_preenchidos: preenchidos,
            via: viaUsada,
            confiavel: viaUsada === 'cdp',
          };
          if (naoEncontrados.length > 0) {
            dadosResp.campos_nao_encontrados = naoEncontrados;
            dadosResp.aviso = `Preenchido: ${preenchidos.join(', ')}. Não encontrado nesta tela: ${naoEncontrados.join(', ')} (se o login for em 2 etapas, avance e chame preencher_cofre novamente com o campo restante).`;
          }
          return { ok: true, dados: dadosResp };
        }

        case 'selecionar': {
          let aba = await resolverAbaAlvo(params, cfg, true);
          aba = await exigirAprovacaoERevalidar('selecionar', aba);
          await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, 'selecionar', params, contexto);
          const seletor = String(params.seletor ?? params.selector ?? '');
          if (!seletor) throw new Error('Informe o seletor do campo <select>.');
          const res = await executarNaPagina(aba.id, fnSelecionar, [
            seletor,
            params.valor ?? params.value ?? null,
            params.rotulo ?? params.texto ?? null,
          ]);
          if (!res?.ok) throw new Error(res?.erro || 'Falha ao selecionar opção.');
          return { ok: true, dados: { tab_id: aba.id, selecionado: true, valor: res.valor, rotulo: res.rotulo } };
        }

        case 'tecla': {
          let aba = await resolverAbaAlvo(params, cfg, true);
          garantirNaoAlvoAprovacaoMuseParams(aba, params);
          aba = await exigirAprovacaoERevalidar('tecla', aba);
          garantirNaoAlvoAprovacaoMuseParams(aba, params);
          if (ehUrlMuse(aba.url || '')) {
            const focoCartao = await executarNaPagina(aba.id, fnVerificarFocoCartaoMuse, []);
            if (focoCartao?.bloqueado) {
              throw new Error('Cartão de aprovação da Meta Muse AI só pode ser acionado pela ação muse.');
            }
          }
          await garantirGrupoRoxo(aba.id);
          const tecla = String(params.tecla ?? params.key ?? 'Enter');
          await avisarOverlayExecutando(aba.id, 'tecla', { ...params, tecla }, contexto);
          const usarReal = params.real !== false && cfg.usar_debugger && Boolean(chromeApi?.debugger?.sendCommand);
          if (usarReal && (await anexarDebugger(aba.id, cfg))) {
            if (!aba.active) await aplicarFocoEmuladoSegundoPlano(aba.id, cfg);
            const info = normalizarTeclaCdp(tecla, params.modificadores || {});
            await despacharTeclaCdp(aba.id, info);
            return { ok: true, dados: { tab_id: aba.id, tecla, via: 'cdp', confiavel: true, modifiers: info.modifiers } };
          }
          const res = await executarNaPagina(aba.id, fnEnviarTecla, [tecla, params.modificadores || {}]);
          if (res && res.ok === false) {
            throw new Error(res.erro || 'Falha ao enviar tecla.');
          }
          return { ok: true, dados: { tab_id: aba.id, tecla: res?.tecla || tecla, via: 'dom', confiavel: false } };
        }

        case 'rolar': {
          let aba = await resolverAbaAlvo(params, cfg, true);
          aba = await exigirAprovacaoERevalidar('rolar', aba, { verificarMensageiro: false });
          await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, 'rolar', params, contexto);
          const seletor = params.seletor ?? params.selector ?? null;
          const dx = Number(params.dx ?? 0) || 0;
          const dy = Number(params.dy ?? 400) || 0;
          const para = params.para ?? null;
          const usarReal = params.real !== false && !para && cfg.usar_debugger && Boolean(chromeApi?.debugger?.sendCommand);
          if (usarReal && (await anexarDebugger(aba.id, cfg))) {
            const ponto = await executarNaPagina(aba.id, fnObterPontoRolagem, [
              seletor,
              typeof params.x === 'number' ? params.x : null,
              typeof params.y === 'number' ? params.y : null,
            ]);
            if (ponto && !ponto.ok) {
              throw new Error(ponto.erro || 'Elemento para rolagem não encontrado.');
            }
            const px = typeof ponto?.x === 'number' ? ponto.x : 400;
            const py = typeof ponto?.y === 'number' ? ponto.y : 300;
            await chromeApi.debugger.sendCommand({ tabId: aba.id }, 'Input.dispatchMouseEvent', {
              type: 'mouseWheel',
              x: px,
              y: py,
              deltaX: dx,
              deltaY: dy,
            });
            const posFinal = await executarNaPagina(aba.id, fnObterPontoRolagem, [null, px, py]).catch(() => null);
            return {
              ok: true,
              dados: {
                tab_id: aba.id,
                via: 'cdp',
                confiavel: true,
                scroll_x: posFinal?.scroll_x ?? ponto?.scroll_x ?? 0,
                scroll_y: posFinal?.scroll_y ?? ponto?.scroll_y ?? 0,
              },
            };
          }
          const res = await executarNaPagina(aba.id, fnRolar, [
            dx,
            dy,
            para,
            seletor,
          ]);
          if (!res?.ok) throw new Error(res?.erro || 'Falha ao rolar a página.');
          return { ok: true, dados: { tab_id: aba.id, via: 'dom', confiavel: false, scroll_x: res.scroll_x, scroll_y: res.scroll_y } };
        }

        case 'esperar': {
          const inicio = Date.now();
          const seletor = params.seletor ?? params.selector ?? '';
          const texto = params.texto ?? params.text ?? '';
          const ausente = Boolean(params.ausente);
          const ms = Math.min(25_000, Math.max(0, Number(params.ms ?? params.timeout_ms ?? 1_000) || 1_000));

          if (!seletor && !texto) {
            await aguardarMs(ms);
            return { ok: true, dados: { esperado_ms: Date.now() - inicio } };
          }

          const aba = await resolverAbaAlvo(params, cfg, true);
          await avisarOverlayExecutando(aba.id, 'esperar', params, contexto);
          const limite = inicio + ms;
          while (Date.now() <= limite) {
            const okCond = await executarNaPagina(aba.id, fnVerificarCondicaoEspera, [seletor, texto, ausente]);
            if (okCond) {
              return { ok: true, dados: { tab_id: aba.id, encontrado: true, duracao_ms: Date.now() - inicio } };
            }
            await aguardarMs(150);
          }
          throw new Error('Tempo esgotado aguardando condição na página.');
        }

        case 'avaliar': {
          // Execução estritamente via CDP Runtime.evaluate na aba alvo (sem execução dinâmica local).
          let aba = await resolverAbaAlvo(params, cfg, true);
          if (ehUrlMuse(aba.url || '')) {
            throw new Error(
              'Executar JavaScript (avaliar) é bloqueado em https://muse.ai/*. Use a ação dedicada muse.',
            );
          }
          const hostMens = hostEmMensageiroProtegido(extrairHost(aba.url || ''), cfg);
          if (hostMens) {
            throw new Error(
              `Executar JavaScript (avaliar) é bloqueado em mensageiros pessoais protegidos (${hostMens}). Use leitura (ler/print) ou peça ação humana (ajuda).`,
            );
          }
          aba = await exigirAprovacaoERevalidar('avaliar', aba, {
            verificarMensageiro: false,
            optsRevalidacao: { bloquearAvaliarMensageiro: true },
          });
          await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, 'avaliar', params, contexto);
          const expressao = String(params.expressao ?? params.codigo ?? '').trim();
          if (!expressao) throw new Error('Informe a expressão para avaliar na página.');
          const anexado = await anexarDebugger(aba.id, cfg);
          if (!anexado || !chromeApi?.debugger?.sendCommand) {
            throw new Error('Ação avaliar requer depurador da aba habilitado.');
          }
          const resp = await chromeApi.debugger.sendCommand({ tabId: aba.id }, 'Runtime.evaluate', {
            expression: expressao,
            returnByValue: true,
            awaitPromise: true,
          });
          if (resp?.exceptionDetails) {
            const msg = resp.exceptionDetails.exception?.description || resp.exceptionDetails.text || 'Erro na avaliação.';
            throw new Error(String(msg).slice(0, 400));
          }
          return {
            ok: true,
            dados: {
              tab_id: aba.id,
              tipo: resp?.result?.type || 'undefined',
              resultado: resp?.result?.value ?? null,
            },
          };
        }

        case 'cookies': {
          // C7-23: apenasMetadados é TRUE por padrão; nunca vaza value/storage sem pedido explícito interno.
          const apenasMetadados = params.apenasMetadados !== false && params.apenas_metadados !== false;
          const incluirStorage = !apenasMetadados && Boolean(params.incluirStorage || params.incluir_storage);
          let dominios = Array.isArray(params.dominios) ? params.dominios.map(normalizarDominio).filter(Boolean) : [];
          if (dominios.length === 0 && typeof params.dominio === 'string') {
            const d = normalizarDominio(params.dominio);
            if (d) dominios = [d];
          }
          if (dominios.length === 0 && typeof params.url === 'string') {
            const raiz = dominioRaiz(params.url);
            if (raiz) dominios = [raiz];
          }
          if (dominios.length === 0) {
            const aba = await resolverAbaAlvo(params, cfg, false);
            if (aba?.url) {
              const hostAba = normalizarDominio(aba.url);
              const alvo = cfg.modo === 'grupo' ? hostAba : dominioRaiz(aba.url);
              if (alvo) dominios = [alvo];
            }
          }
          if (dominios.length === 0) {
            throw new Error('Informe um domínio válido para ler cookies.');
          }

          // C7-20.3: respeita dominios_bloqueados mesmo quando dominios é passado explicitamente.
          if (cfg.dominios_bloqueados.length > 0) {
            for (const d of dominios) {
              if (hostCasaComDominios(d, cfg.dominios_bloqueados)) {
                throw new Error(`Domínio bloqueado pelas configurações da pessoa: ${d}`);
              }
            }
          }

          if (!apenasMetadados && !houveAprovacao) {
            const mensCookie = dominios.map((d) => dominioAbrangeMensageiroProtegido(d, cfg)).find(Boolean);
            if (
              mensCookie &&
              (await verificarAprovacaoMensageiroProtegido('cookies', mensCookie, params, contexto, cfg, obterPrazoRestante(), obterDecorridoMs()))
            ) {
              houveAprovacao = true;
            }
          }
          if (
            !apenasMetadados &&
            !houveAprovacao &&
            (await verificarAprovacaoModoAprovar('cookies', params, contexto, cfg, obterPrazoRestante(), obterDecorridoMs()))
          ) {
            houveAprovacao = true;
          }

          // C7-20.3: no modo grupo, cookies ficam estritamente restritos aos domínios das abas do grupo roxo.
          const estadoAtual = await armazenamento.lerEstadoSessao();
          if (cfg.modo === 'grupo') {
            const domsGrupo = await obterDominiosDoGrupoRoxo(cfg);
            if (domsGrupo.length === 0) {
              throw new Error(`Modo grupo ativo: nenhuma aba web no grupo roxo ${PRODUTO} para ler cookies.`);
            }
            for (const d of dominios) {
              if (!hostCasaComDominios(d, domsGrupo)) {
                throw new Error(`Modo grupo ativo: domínio "${d}" fora das abas do grupo roxo ${PRODUTO}.`);
              }
            }
          }

          if (!chromeApi?.cookies?.getAll) {
            throw new Error('API chrome.cookies indisponível.');
          }
          const brutos = (await chromeApi.cookies.getAll({})) || [];
          const cookies = filtrarCookiesPorDominios(brutos, dominios, apenasMetadados).filter(
            (c) => !(cfg.dominios_bloqueados.length > 0 && hostCasaComDominios(c.domain, cfg.dominios_bloqueados)),
          );
          const dados = {
            apenasMetadados,
            dominios,
            total: cookies.length,
            cookies,
          };

          if (incluirStorage) {
            const abas = (await chromeApi.tabs.query({})) || [];
            const origensBrutas = [];
            for (const t of abas) {
              if (!t.id || !t.url) continue;
              if (cfg.modo === 'grupo' && (typeof estadoAtual.grupo_id !== 'number' || t.groupId !== estadoAtual.grupo_id)) {
                continue;
              }
              const h = extrairHost(t.url);
              if (!h || !hostCasaComDominios(h, dominios)) continue;
              if (cfg.dominios_bloqueados.length > 0 && hostCasaComDominios(h, cfg.dominios_bloqueados)) continue;
              try {
                const ls = await executarNaPagina(t.id, fnExtrairLocalStorage, []);
                if (ls) origensBrutas.push(ls);
              } catch {
                // ignora aba sem acesso de script
              }
            }
            dados.storage = filtrarStoragePorDominios(origensBrutas, dominios);
          }

          return { ok: true, dados };
        }

        case 'rede': {
          const aba = await resolverAbaAlvo(params, cfg, true);
          await avisarOverlayExecutando(aba.id, 'rede', params, contexto);
          const sub = String(params.acao_rede || params.modo || 'ler').toLowerCase();
          if (sub === 'limpar') {
            buffers.rede.set(aba.id, []);
            return { ok: true, dados: { tab_id: aba.id, limpo: true, requisicoes: [] } };
          }
          if (await anexarDebugger(aba.id, cfg)) {
            await chromeApi.debugger.sendCommand({ tabId: aba.id }, 'Network.enable', {});
          }
          const lista = garantirBuffer(buffers.rede, aba.id);
          return { ok: true, dados: { tab_id: aba.id, total: lista.length, requisicoes: lista.slice(-100) } };
        }

        case 'console': {
          const aba = await resolverAbaAlvo(params, cfg, true);
          await avisarOverlayExecutando(aba.id, 'console', params, contexto);
          const sub = String(params.acao_console || params.modo || 'ler').toLowerCase();
          if (sub === 'limpar') {
            buffers.console.set(aba.id, []);
            return { ok: true, dados: { tab_id: aba.id, limpo: true, entradas: [] } };
          }
          if (await anexarDebugger(aba.id, cfg)) {
            await chromeApi.debugger.sendCommand({ tabId: aba.id }, 'Runtime.enable', {});
            await chromeApi.debugger.sendCommand({ tabId: aba.id }, 'Log.enable', {}).catch(() => {});
          }
          const lista = garantirBuffer(buffers.console, aba.id);
          return { ok: true, dados: { tab_id: aba.id, total: lista.length, entradas: lista.slice(-100) } };
        }

        case 'transferir_arquivo': {
          // C7-20.2 / C7-22.1: allowlist_transfer nasce vazia []; recusa qualquer redirect (a URL deve ser a final).
          let v = validarUrlTransferencia(params.url, cfg.allowlist_transfer);
          if (!v.ok) throw new Error(v.erro);
          let aba = await resolverAbaAlvo(params, cfg, true);
          const hostMensXfer = hostEmMensageiroProtegido(extrairHost(aba.url || ''), cfg)
            || hostEmMensageiroProtegido(extrairHost(v.url), cfg);
          let esperouXfer = false;
          let aprovouMensXfer = false;
          if (
            !houveAprovacao &&
            hostMensXfer &&
            (await verificarAprovacaoMensageiroProtegido('transferir_arquivo', hostMensXfer, params, contexto, cfg, obterPrazoRestante(), obterDecorridoMs()))
          ) {
            houveAprovacao = true;
            esperouXfer = true;
            aprovouMensXfer = true;
          }
          if (
            !houveAprovacao &&
            (await verificarAprovacaoModoAprovar(
              'transferir_arquivo',
              params,
              contexto,
              cfg,
              obterPrazoRestante(),
              obterDecorridoMs(),
              extrairHost(aba.url || ''),
            ))
          ) {
            houveAprovacao = true;
            esperouXfer = true;
          }
          if (esperouXfer) {
            const reval = await revalidarAbaAposAprovacao(aba, cfg, {
              aprovouMensageiro: aprovouMensXfer,
              exigirMensageiroSeNovo: !aprovouMensXfer,
            });
            aba = reval.aba;
            cfg = reval.cfg;
            v = validarUrlTransferencia(params.url, cfg.allowlist_transfer);
            if (!v.ok) throw new Error(v.erro);
          }
          await garantirGrupoRoxo(aba.id);
          await avisarOverlayExecutando(aba.id, 'transferir_arquivo', params, contexto);
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), TIMEOUT_TRANSFER_MS);
          let resp;
          let urlFinal;
          try {
            const busca = await buscarArquivoTransferenciaSeguro(v.url, cfg.allowlist_transfer, ctrl.signal);
            resp = busca.resp;
            urlFinal = busca.urlFinal;
          } finally {
            clearTimeout(timer);
          }
          if (!resp.ok) {
            throw new Error(`Falha ao baixar arquivo para transferência (HTTP ${resp.status}).`);
          }
          const buf = await resp.arrayBuffer();
          if (buf.byteLength === 0 || buf.byteLength > MAX_TRANSFER_BYTES) {
            throw new Error('Arquivo vazio ou acima do teto de transferência (25 MiB).');
          }
          const mime = String(params.mime || resp.headers?.get?.('content-type') || 'application/octet-stream').split(';')[0].trim();
          const nomePadrao = new URL(urlFinal).pathname.split('/').pop() || 'arquivo.bin';
          const nomeArquivo = sanitizarNomeArquivoDownload(params.nome_arquivo || params.nome || nomePadrao) || 'arquivo.bin';
          const b64 = arrayBufferParaBase64(buf);
          const res = await executarNaPagina(aba.id, fnAplicarArquivoEmInput, [
            params.seletor ?? params.selector ?? '',
            nomeArquivo,
            mime,
            b64,
          ]);
          if (!res?.ok) throw new Error(res?.erro || 'Não foi possível anexar o arquivo na página.');
          return { ok: true, dados: { tab_id: aba.id, transferido: true, ...res } };
        }

        case 'baixar': {
          const v = await validarDestinoNavegacaoOuErro(params.url, cfg);
          if (cfg.modo === 'grupo') {
            const hostsGrupo = await obterHostsExatosDoGrupoRoxo(cfg);
            const hostDownload = normalizarDominio(v.host);
            if (hostsGrupo.size === 0 || !hostDownload || !hostsGrupo.has(hostDownload)) {
              throw new Error(`Modo grupo ativo: download de "${v.host}" fora do host exato das abas do grupo roxo ${PRODUTO}.`);
            }
          }
          const mensageirosAprovados = new Set();
          const dominiosAprovados = new Set();
          const mensInicial = hostEmMensageiroProtegido(v.host, cfg);
          if (
            !houveAprovacao &&
            mensInicial &&
            (await verificarAprovacaoMensageiroProtegido('baixar', v.host, params, contexto, cfg, obterPrazoRestante(), obterDecorridoMs()))
          ) {
            houveAprovacao = true;
            mensageirosAprovados.add(mensInicial);
          }
          if (
            !houveAprovacao &&
            (await verificarAprovacaoModoAprovar('baixar', params, contexto, cfg, obterPrazoRestante(), obterDecorridoMs(), v.host))
          ) {
            houveAprovacao = true;
            if (mensInicial) mensageirosAprovados.add(mensInicial);
          }
          if (
            await verificarDominioNovoSeNecessario(
              v.dominioRaiz,
              'baixar',
              contexto,
              cfg,
              obterPrazoRestante(),
              obterDecorridoMs(),
            )
          ) {
            houveAprovacao = true;
            cfg = await armazenamento.lerConfig();
            if (cfg.pausada) throw new Error('Extensão pausada pela pessoa.');
          }
          if (v.dominioRaiz) dominiosAprovados.add(v.dominioRaiz);
          if (!chromeApi?.downloads?.download) {
            throw new Error('API chrome.downloads indisponível.');
          }
          const { urlFinalValidada, dataUrl } = await baixarArquivoSeguroPassoUnico(
            v.url,
            cfg,
            params,
            contexto,
            {
              obterPrazoRestante,
              obterDecorridoMs,
              marcarAprovacao,
              mensageirosAprovados,
              dominiosAprovados,
            },
          );
          const filename = sanitizarNomeArquivoDownload(params.arquivo || params.filename);
          const opcoes = { url: dataUrl, saveAs: false };
          if (filename) opcoes.filename = filename;
          const downloadId = await chromeApi.downloads.download(opcoes);
          return { ok: true, dados: { download_id: downloadId, url: urlFinalValidada, arquivo: filename || null } };
        }

        case 'limpar_destaques': {
          const tabIdParam = extrairTabIdParam(params);
          const alvos = tabIdParam !== null ? [{ id: tabIdParam }] : await listarAbasVisiveis(cfg);
          let totalRemovidos = 0;
          const abasLimpas = [];
          for (const t of alvos) {
            if (!t.id) continue;
            try {
              const r = await executarNaPagina(t.id, fnLimparDestaques, []);
              totalRemovidos += r?.removidos || 0;
              abasLimpas.push(t.id);
            } catch {
              // ignora abas restritas (chrome://)
            }
          }
          return { ok: true, dados: { limpo: true, removidos: totalRemovidos, abas: abasLimpas } };
        }

        case 'muse': {
          const operacao = normalizarOperacaoMuse(params.operacao);
          if (!operacao) {
            throw new Error(
              'Informe operacao válida para muse (estado, abrir, listar_conversas, abrir_conversa, nova_conversa, enviar, ler_mensagens, esperar, expandir_pendente, aprovar, aprovar_todos, recusar, parar, cota).',
            );
          }

          const acessoTotal = ehAcessoTotal(cfg);
          const politicaMuse = acessoTotal ? 'tudo' : normalizarPoliticaAprovacaoMuse(cfg.muse_aprovacao);

          if (operacao === 'abrir') {
            const existente = await resolverAbaMuse(params, cfg, false);
            if (existente) {
              if (params.ativa === true && chromeApi?.tabs?.update) {
                await chromeApi.tabs.update(existente.id, { active: true });
              }
              await garantirPonteMuseMain(existente.id, false);
              return {
                ok: true,
                dados: {
                  tab_id: existente.id,
                  url: existente.url || URL_MUSE_INICIAL,
                  titulo: existente.title || '',
                  reutilizada: true,
                  politica_aprovacao: politicaMuse,
                },
              };
            }

            if (
              cfg.modo === 'aprovar' &&
              (await verificarAprovacaoModoAprovar('abrir', { url: URL_MUSE_INICIAL }, contexto, cfg, obterPrazoRestante(), obterDecorridoMs(), HOST_MUSE))
            ) {
              houveAprovacao = true;
            }
            if (
              await verificarDominioNovoSeNecessario(
                HOST_MUSE,
                'abrir',
                contexto || 'Abrir Meta Muse AI (https://muse.ai/)',
                cfg,
                obterPrazoRestante(),
                obterDecorridoMs(),
              )
            ) {
              houveAprovacao = true;
            }
            const ativa = Boolean(params.ativa);
            const novaAba = await chromeApi.tabs.create({ url: URL_MUSE_INICIAL, active: ativa });
            const grupoId = await garantirGrupoRoxo(novaAba.id);
            const focoEmulado = !ativa ? await aplicarFocoEmuladoSegundoPlano(novaAba.id, cfg) : false;
            await avisarOverlayExecutando(novaAba.id, 'muse:abrir', params, contexto);
            return {
              ok: true,
              dados: {
                tab_id: novaAba.id,
                url: URL_MUSE_INICIAL,
                ativa,
                grupo_id: grupoId,
                foco_emulado: focoEmulado,
                reutilizada: false,
                politica_aprovacao: politicaMuse,
              },
            };
          }

          let aba = await resolverAbaMuse(params, cfg, true);

          if (OPERACOES_MUSE_ESCRITA.has(operacao) && operacao !== 'aprovar') {
            let esperouMuse = false;
            let aprovouMensMuse = false;
            if (
              hostEmMensageiroProtegido(HOST_MUSE, cfg) &&
              (await verificarAprovacaoMensageiroProtegido(
                `muse:${operacao}`,
                HOST_MUSE,
                params,
                contexto,
                cfg,
                obterPrazoRestante(),
                obterDecorridoMs(),
              ))
            ) {
              houveAprovacao = true;
              esperouMuse = true;
              aprovouMensMuse = true;
            }
            if (
              !houveAprovacao &&
              cfg.modo === 'aprovar' &&
              (await verificarAprovacaoModoAprovar(
                'clicar',
                { seletor: `muse:${operacao}`, texto: params.texto || params.titulo || '' },
                contexto,
                cfg,
                obterPrazoRestante(),
                obterDecorridoMs(),
                HOST_MUSE,
              ))
            ) {
              houveAprovacao = true;
              esperouMuse = true;
            }
            if (esperouMuse) {
              const reval = await revalidarAbaAposAprovacao(aba, cfg, {
                exigirMuse: true,
                aprovouMensageiro: aprovouMensMuse,
                exigirMensageiroSeNovo: !aprovouMensMuse,
              });
              aba = reval.aba;
              cfg = reval.cfg;
            }
          }

          await avisarOverlayExecutando(aba.id, `muse:${operacao}`, params, contexto);

          if (operacao === 'estado') {
            const ponte = await garantirPonteMuseMain(aba.id, Boolean(params.atualizar_cota));
            const est = await executarNaPagina(aba.id, fnMuseLerEstado, []);
            const cotaCache = (await armazenamento.lerCotaMuseCache?.()) || null;
            const cotaAtual = est?.cota || ponte?.cota || cotaCache || null;
            if ((est?.cota || ponte?.cota) && armazenamento.salvarCotaMuseCache) {
              await armazenamento.salvarCotaMuseCache(est?.cota || ponte?.cota);
            }
            const logMuse = (await armazenamento.lerLogAprovacoesMuse?.()) || { hoje: 0, recentes: [] };
            const aprovacoes = Array.isArray(est?.aprovacoes_pendentes)
              ? est.aprovacoes_pendentes.map((c) => {
                  const classificacao = classificarCartaoAprovacaoMuse(c.texto || c.texto_acao, {
                    cabecalho: c.cabecalho_acao || c.titulo,
                    termosBloqueados: cfg.muse_termos_bloqueados,
                  });
                  return {
                    ...c,
                    classificacao,
                    decisao: decidirAprovacaoMuse(classificacao, politicaMuse),
                  };
                })
              : [];
            const pendentesRecolhidos = Array.isArray(est?.pendentes_recolhidos)
              ? est.pendentes_recolhidos.map((p) => {
                  const classificacao = classificarCartaoAprovacaoMuse(p.texto_acao || p.titulo, {
                    cabecalho: p.titulo,
                    termosBloqueados: cfg.muse_termos_bloqueados,
                  });
                  return {
                    ...p,
                    classificacao,
                    decisao: decidirAprovacaoMuse(classificacao, politicaMuse),
                  };
                })
              : [];
            return {
              ok: true,
              dados: {
                tab_id: aba.id,
                ...(est || {}),
                cota: cotaAtual,
                aprovacoes_pendentes: aprovacoes,
                pendentes_recolhidos: pendentesRecolhidos,
                politica_aprovacao: politicaMuse,
                acesso_total: acessoTotal,
                config_muse: {
                  politica: politicaMuse,
                  auto_aprovar: Boolean(acessoTotal || cfg.muse_auto_aprovar),
                  expandir_pendentes: Boolean(acessoTotal || cfg.muse_expandir_pendentes),
                  preferir_sempre_permitir: Boolean(cfg.muse_preferir_sempre_permitir),
                },
                aprovacoes_hoje: logMuse.hoje || 0,
                ultimas_aprovacoes: Array.isArray(logMuse.recentes) ? logMuse.recentes.slice(0, 10) : [],
              },
            };
          }

          if (operacao === 'cota') {
            const ponte = await garantirPonteMuseMain(aba.id, true);
            const est = await executarNaPagina(aba.id, fnMuseLerEstado, []);
            const cotaCache = (await armazenamento.lerCotaMuseCache?.()) || null;
            const cotaAtual = ponte?.cota || est?.cota || cotaCache || null;
            if ((ponte?.cota || est?.cota) && armazenamento.salvarCotaMuseCache) {
              await armazenamento.salvarCotaMuseCache(ponte?.cota || est?.cota);
            }
            return {
              ok: true,
              dados: {
                tab_id: aba.id,
                cota: cotaAtual,
                politica_aprovacao: politicaMuse,
              },
            };
          }

          if (operacao === 'listar_conversas') {
            await garantirPonteMuseMain(aba.id, false);
            const lista = await executarNaPagina(aba.id, fnMuseListarConversas, []);
            return { ok: true, dados: { tab_id: aba.id, ...(lista || { total: 0, conversas: [] }) } };
          }

          if (operacao === 'abrir_conversa') {
            await garantirPonteMuseMain(aba.id, false);
            const res = await executarNaPagina(aba.id, fnMuseAbrirConversa, [
              params.conversa_id ?? params.conversaId ?? '',
              params.titulo ?? '',
            ]);
            if (!res?.ok) throw new Error(res?.erro || 'Não foi possível abrir a conversa na Meta Muse AI.');
            return { ok: true, dados: { tab_id: aba.id, ...res } };
          }

          if (operacao === 'nova_conversa') {
            const res = await executarNaPagina(aba.id, fnMuseNovaConversa, []);
            if (!res?.ok) throw new Error(res?.erro || 'Não foi possível iniciar nova conversa na Meta Muse AI.');
            return { ok: true, dados: { tab_id: aba.id, ...res } };
          }

          if (operacao === 'enviar') {
            const textoEnvio = String(params.texto ?? '');
            if (!textoEnvio.trim()) throw new Error('Informe texto para enviar à Meta Muse AI.');
            if (textoEnvio.length > LIMITES_MUSE.maxTextoEnvio) {
              throw new Error(`Texto excede o limite de ${LIMITES_MUSE.maxTextoEnvio} caracteres para a Meta Muse AI.`);
            }
            const res = await executarNaPagina(aba.id, fnMuseEnviarMensagem, [textoEnvio]);
            if (!res?.ok) throw new Error(res?.erro || 'Não foi possível enviar mensagem na Meta Muse AI.');
            return { ok: true, dados: { tab_id: aba.id, ...res } };
          }

          if (operacao === 'ler_mensagens') {
            await garantirPonteMuseMain(aba.id, false);
            const limite = Math.min(
              LIMITES_MUSE.maxMensagens,
              Math.max(1, Number(params.limite) || LIMITES_MUSE.padraoMensagens),
            );
            const res = await executarNaPagina(aba.id, fnMuseLerMensagens, [
              limite,
              LIMITES_MUSE.maxCharsMensagem,
              LIMITES_MUSE.maxCharsTotalMensagens,
            ]);
            return { ok: true, dados: { tab_id: aba.id, ...(res || { total: 0, mensagens: [] }) } };
          }

          if (operacao === 'esperar') {
            const timeoutMs = Math.min(
              LIMITES_MUSE.maxEsperaMs,
              Math.max(LIMITES_MUSE.minEsperaMs, Number(params.timeout_ms ?? params.timeoutMs) || LIMITES_MUSE.padraoEsperaMs),
            );
            if (!aba.active) {
              await aplicarFocoEmuladoSegundoPlano(aba.id, cfg);
            }
            const res = await executarNaPagina(aba.id, fnMuseEsperarEvento, [
              timeoutMs,
              Boolean(params.observar_nao_lida ?? params.observarNaoLida),
            ]);
            return { ok: true, dados: { tab_id: aba.id, ...(res || { evento: 'ocioso' }) } };
          }

          if (operacao === 'expandir_pendente') {
            const indice = Number.isInteger(params.indice) && params.indice >= 0 ? params.indice : 0;
            const res = await executarNaPagina(aba.id, fnMuseExpandirPendentePainel, [indice]);
            if (!res?.ok) throw new Error(res?.erro || 'Nenhuma pendência recolhida na fila Análise pendente.');
            return { ok: true, dados: { tab_id: aba.id, ...res } };
          }

          if (operacao === 'aprovar') {
            const indice = Number.isInteger(params.indice) && params.indice >= 0 ? params.indice : 0;
            let cartao = await executarNaPagina(aba.id, fnMuseInspecionarCartaoAprovacao, [indice]);
            let expandidoAutomaticamente = false;
            if (!cartao?.encontrado && params.expandir_pendente === true) {
              const exp = await executarNaPagina(aba.id, fnMuseExpandirPendentePainel, [indice]);
              if (exp?.ok) {
                expandidoAutomaticamente = true;
                await new Promise((r) => setTimeout(r, 260));
                cartao = await executarNaPagina(aba.id, fnMuseInspecionarCartaoAprovacao, [0]);
              }
            }
            if (!cartao?.encontrado) {
              throw new Error('Nenhum cartão de aprovação pendente na Meta Muse AI.');
            }
            if (cartao.desabilitado) {
              throw new Error('O botão de aprovação da Meta Muse AI está desabilitado no momento.');
            }
            const classificacao = classificarCartaoAprovacaoMuse(cartao.texto || cartao.texto_acao, {
              cabecalho: cartao.cabecalho_acao || cartao.titulo,
              termosBloqueados: cfg.muse_termos_bloqueados,
            });
            const decisao = decidirAprovacaoMuse(classificacao, politicaMuse);
            if (!decisao.permitido) {
              throw new Error(decisao.motivo);
            }
            const exigeHumano =
              decisao.requerHumano || cfg.modo === 'aprovar' || Boolean(hostEmMensageiroProtegido(HOST_MUSE, cfg));
            if (exigeHumano) {
              await verificarAprovacaoCartaoMuse(
                cartao,
                classificacao,
                contexto,
                cfg,
                obterPrazoRestante(),
                obterDecorridoMs(),
              );
              houveAprovacao = true;
              const reval = await revalidarAbaAposAprovacao(aba, cfg, {
                exigirMuse: true,
                aprovouMensageiro: true,
              });
              aba = reval.aba;
              cfg = reval.cfg;
            }
            const tentarSempre = Boolean(
              cfg.muse_preferir_sempre_permitir &&
                params.sempre_permitir !== false &&
                !exigeHumano &&
                classificacao === 'leitura',
            );
            const res = await executarNaPagina(aba.id, fnMuseClicarAprovacao, [
              cartao.indice,
              'aprovar',
              cartao.texto,
              tentarSempre,
            ]);
            if (!res?.ok) throw new Error(res?.erro || 'Falha ao aprovar cartão na Meta Muse AI.');
            const aprovadoPor = exigeHumano
              ? 'humano'
              : politicaMuse === 'tudo'
                ? 'politica_tudo'
                : politicaMuse === 'tudo_exceto_pagamento'
                  ? 'politica_tudo_exceto_pagamento'
                  : 'politica_somente_leitura';
            await armazenamento.registrarAprovacaoMuse?.({
              titulo: cartao.titulo,
              acao: res.rotulo || 'Permitir',
              classificacao,
              origem: exigeHumano ? 'humano' : 'agente',
            });
            return {
              ok: true,
              dados: {
                tab_id: aba.id,
                classificacao,
                aprovado_por: aprovadoPor,
                expandido_pendente: expandidoAutomaticamente,
                titulo_cartao: cartao.titulo,
                ...res,
              },
            };
          }

          if (operacao === 'aprovar_todos') {
            const limite = Math.min(20, Math.max(1, Number(params.limite) || 10));
            const expandirPendente =
              params.expandir_pendente === undefined
                ? Boolean(acessoTotal || cfg.muse_expandir_pendentes)
                : Boolean(params.expandir_pendente);
            const tentarSempre = Boolean(cfg.muse_preferir_sempre_permitir && params.sempre_permitir !== false);
            const exigeHumanoPorModo = cfg.modo === 'aprovar' || Boolean(hostEmMensageiroProtegido(HOST_MUSE, cfg));

            const aprovados = [];
            const bloqueados = [];
            const aguardandoHumano = [];
            const expiradosOuImutaveis = [];
            const erros = [];
            let cursor = 0;
            let cursorPendente = 0;
            let iteracoes = 0;

            while (aprovados.length < limite && iteracoes < limite + 20) {
              iteracoes += 1;
              let cartao = await executarNaPagina(aba.id, fnMuseInspecionarCartaoAprovacao, [cursor]);
              if (!cartao?.encontrado) {
                if (expandirPendente) {
                  const exp = await executarNaPagina(aba.id, fnMuseExpandirPendentePainel, [cursorPendente]);
                  if (exp?.ok) {
                    await aguardarMs(260);
                    const checaNovo = await executarNaPagina(aba.id, fnMuseInspecionarCartaoAprovacao, [cursor]);
                    if (checaNovo?.encontrado) {
                      cursorPendente = 0;
                      continue;
                    }
                    cursorPendente += 1;
                    continue;
                  }
                }
                break;
              }
              if (cartao.desabilitado) {
                erros.push({ indice: cartao.indice, titulo: cartao.titulo, erro: 'Botão de aprovação desabilitado.' });
                cursor += 1;
                continue;
              }
              const classificacao = classificarCartaoAprovacaoMuse(cartao.texto || cartao.texto_acao, {
                cabecalho: cartao.cabecalho_acao || cartao.titulo,
                termosBloqueados: cfg.muse_termos_bloqueados,
              });
              const decisao = decidirAprovacaoMuse(classificacao, politicaMuse);
              if (!decisao.permitido) {
                bloqueados.push({
                  indice: cartao.indice,
                  titulo: cartao.titulo,
                  classificacao,
                  motivo: decisao.motivo,
                });
                cursor += 1;
                continue;
              }
              if (decisao.requerHumano || exigeHumanoPorModo) {
                aguardandoHumano.push({
                  indice: cartao.indice,
                  titulo: cartao.titulo,
                  classificacao,
                  motivo: exigeHumanoPorModo
                    ? 'Modo de aprovação humana ativo exige confirmação manual.'
                    : decisao.motivo,
                });
                cursor += 1;
                continue;
              }

              const res = await executarNaPagina(aba.id, fnMuseClicarAprovacao, [
                cartao.indice,
                'aprovar',
                cartao.texto,
                tentarSempre && classificacao === 'leitura',
              ]);
              if (res?.ok && res.desmontou === false) {
                expiradosOuImutaveis.push({
                  indice: cartao.indice,
                  titulo: cartao.titulo,
                  classificacao,
                  motivo: 'Cartão permaneceu montado após o clique (provavelmente expirado ou já encerrado).',
                });
                cursor += 1;
                continue;
              }
              if (res?.ok) {
                await armazenamento.registrarAprovacaoMuse?.({
                  titulo: cartao.titulo,
                  acao: res.rotulo || 'Permitir',
                  classificacao,
                  origem: 'agente',
                });
                aprovados.push({
                  indice: cartao.indice,
                  titulo: cartao.titulo,
                  classificacao,
                  acao_cartao: res.acao_cartao,
                  rotulo: res.rotulo,
                });
                await aguardarMs(220);
              } else {
                erros.push({
                  indice: cartao.indice,
                  titulo: cartao.titulo,
                  erro: res?.erro || 'Falha ao aprovar cartão.',
                });
                cursor += 1;
              }
            }

            return {
              ok: true,
              dados: {
                tab_id: aba.id,
                politica_aprovacao: politicaMuse,
                total_aprovados: aprovados.length,
                aprovados,
                bloqueados,
                aguardando_humano: aguardandoHumano,
                expirados_ou_imutaveis: expiradosOuImutaveis,
                erros,
              },
            };
          }

          if (operacao === 'recusar') {
            const indice = Number.isInteger(params.indice) && params.indice >= 0 ? params.indice : 0;
            const cartao = await executarNaPagina(aba.id, fnMuseInspecionarCartaoAprovacao, [indice]);
            if (!cartao?.encontrado) {
              throw new Error('Nenhum cartão de aprovação pendente para recusar na Meta Muse AI.');
            }
            const res = await executarNaPagina(aba.id, fnMuseClicarAprovacao, [
              cartao.indice,
              'recusar',
              cartao.texto,
            ]);
            if (!res?.ok) throw new Error(res?.erro || 'Falha ao recusar cartão na Meta Muse AI.');
            return { ok: true, dados: { tab_id: aba.id, titulo_cartao: cartao.titulo, ...res } };
          }

          if (operacao === 'parar') {
            const res = await executarNaPagina(aba.id, fnMusePararGeracao, []);
            return { ok: true, dados: { tab_id: aba.id, ...(res || { ok: true, parado: false }) } };
          }

          throw new Error(`Operação muse não suportada: ${operacao}`);
        }

        default:
          return { ok: false, dados: {}, erro: `Ação não implementada: ${acao}` };
      }
    } catch (err) {
      return {
        ok: false,
        dados: {},
        erro: String(err?.message || err || 'Erro ao executar comando no Chrome.').slice(0, 500),
      };
    }
  }

  function registrarEventoDebugger(source, method, params) {
    const tabId = source?.tabId;
    if (!tabId) return;
    if (monitoramentoNavegacao.has(tabId)) {
      verificarEventoSsrfCdp(tabId, method, params, monitoramentoNavegacao.get(tabId));
    }
    if (method === 'Network.responseReceived') {
      const lista = garantirBuffer(buffers.rede, tabId);
      const r = params?.response || {};
      lista.push({
        url: String(r.url || '').split('#')[0].slice(0, 512),
        status: Number(r.status || 0),
        mime: String(r.mimeType || ''),
        tipo: String(params?.type || ''),
        em: Date.now(),
      });
      if (lista.length > 100) lista.splice(0, lista.length - 100);
    } else if (method === 'Runtime.consoleAPICalled') {
      const lista = garantirBuffer(buffers.console, tabId);
      const texto = (params?.args || [])
        .map((a) => String(a?.value ?? a?.description ?? a?.type ?? ''))
        .join(' ')
        .slice(0, 500);
      lista.push({ nivel: String(params?.type || 'log'), texto, em: Date.now() });
      if (lista.length > 100) lista.splice(0, lista.length - 100);
    } else if (method === 'Log.entryAdded') {
      const lista = garantirBuffer(buffers.console, tabId);
      const ent = params?.entry || {};
      lista.push({
        nivel: String(ent.level || 'info'),
        texto: String(ent.text || '').slice(0, 500),
        em: Date.now(),
      });
      if (lista.length > 100) lista.splice(0, lista.length - 100);
    }
  }

  function aoDesanexarDebugger(source) {
    if (source?.tabId) {
      debuggerAnexado.delete(source.tabId);
      monitoramentoNavegacao.delete(source.tabId);
    }
  }

  return {
    executarComando,
    capturarImagemAba,
    garantirGrupoRoxo,
    desanexarTodosDebuggers,
    registrarEventoDebugger,
    aoDesanexarDebugger,
  };
}
