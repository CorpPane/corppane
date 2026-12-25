// Conversa no celular (@container conversa <= 620px): topo em 2 linhas, caixa baixa e conversa
// que não pula. Leo, iPhone, 23/12/2026 (tarefa nucleo-portal-celular-topo-e-caixa-apertam-conversa-20261223):
// o topo empilhava 8 faixas (~45% da altura) e a caixa crescia até 40vh, sobrando 1 linha de conversa.
//
// - Gaveta "Detalhes" (botão ao lado do título): modelo, #id, custo, acesso total, contexto, cache,
//   política gerenciada e plano ficam recolhidos e abrem num toque. Só um atributo
//   (`data-n3a-gaveta` na raiz) e CSS (`css/lazy/n3a-celular.css`): nada muda de lugar no DOM.
// - Teclado aberto (visualViewport bem menor que a janela): `data-n3a-teclado` na raiz, para o CSS
//   baixar o teto da caixa (a janela de layout do iPhone não encolhe com o teclado).
// - Âncora de rolagem: quando a linha do tempo muda de tamanho (gaveta, caixa crescendo, faixa nova),
//   quem está no fim continua no fim e quem subiu para ler continua vendo o mesmo trecho.
// Carregado com o topo (n3a-topo-conversa.js): 0 B na Faixa 1. CSP C-8: só h(), botao(),
// setAttribute e classList; nenhum estilo inline.

import { h, botao, icone, limpar } from '../dom.js';

const ATR_GAVETA = 'data-n3a-gaveta';
const ATR_TECLADO = 'data-n3a-teclado';
/** Diferença entre a janela e a parte visível que conta como teclado (a mesma do main.js). */
const TECLADO_MIN_PX = 140;

/**
 * Liga o CSS do celular. `pronto` roda quando ele já vale: é ele que esconde o botão da gaveta e a
 * pílula de custo fora do celular, então os dois só aparecem depois dele (sem piscar no desktop
 * enquanto o arquivo chega; se ele não carregar, a conversa fica com o topo de antes).
 */
export function garantirCssCelular(pronto) {
  if (typeof document === 'undefined') return;
  let link = document.getElementById('css-lazy-n3a-celular');
  if (!link) {
    if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url) || !document.head) return;
    link = h('link', {
      id: 'css-lazy-n3a-celular',
      rel: 'stylesheet',
      href: new URL('../../css/lazy/n3a-celular.css', import.meta.url).href,
    });
    document.head.append(link);
  }
  if (typeof pronto !== 'function') return;
  if (link.sheet) pronto();
  else link.addEventListener('load', () => pronto(), { once: true });
}

/** Gaveta aberta nesta conversa? */
export function gavetaAberta(c) {
  return !!(c && c.raiz && c.raiz.getAttribute(ATR_GAVETA) === 'aberta');
}

/** Abre, fecha (`abrir` true/false) ou alterna a gaveta de detalhes do topo. */
export function alternarGaveta(c, abrir) {
  if (!c || !c.raiz || !c.n3aCel) return false;
  const ab = abrir === undefined ? !gavetaAberta(c) : !!abrir;
  if (ab) c.raiz.setAttribute(ATR_GAVETA, 'aberta');
  else c.raiz.removeAttribute(ATR_GAVETA);
  c.n3aCel.bt.setAttribute('aria-expanded', ab ? 'true' : 'false');
  return ab;
}

/** O custo do botão de uso (que some do topo no celular) espelhado na gaveta. */
function espelharUso(c) {
  const cel = c.n3aCel;
  if (!cel) return;
  const g = c.elUsoGasto;
  const texto = g && !g.hidden ? String(g.textContent || '').trim() : '';
  cel.gasto.hidden = !texto || !cel.css;
  cel.gastoTxt.textContent = texto;
  const rot = c.btUso && c.btUso.getAttribute ? (c.btUso.getAttribute('aria-label') || '') : '';
  cel.gasto.setAttribute('aria-label', rot ? `${rot}. Ver contexto e gasto` : `Gasto ${texto}. Ver contexto e gasto`);
}

/** Marca a raiz quando o teclado virtual cobre parte da janela (visualViewport menor). */
function ligarTeclado(c) {
  const vv = typeof window !== 'undefined' ? window.visualViewport : null;
  if (!vv || typeof vv.addEventListener !== 'function') return;
  const medir = () => {
    if (c.destruida) return;
    const zoom = typeof vv.scale === 'number' && vv.scale > 1.05;
    const aberto = !zoom && (window.innerHeight - vv.height) > TECLADO_MIN_PX;
    if (aberto) c.raiz.setAttribute(ATR_TECLADO, 'aberto');
    else c.raiz.removeAttribute(ATR_TECLADO);
  };
  vv.addEventListener('resize', medir);
  vv.addEventListener('scroll', medir);
  if (Array.isArray(c.desligar)) {
    c.desligar.push(() => {
      vv.removeEventListener('resize', medir);
      vv.removeEventListener('scroll', medir);
    });
  }
  medir();
}

/**
 * Âncora da linha do tempo: o tamanho dela muda quando algo acima ou abaixo muda de altura
 * (gaveta, faixa nova, caixa crescendo com o ditado). No fim, segue no fim; fora dele, o trecho
 * que a pessoa lê fica parado na tela (o topo da lista desceu ou subiu: compensa a rolagem).
 */
function ligarAncora(c) {
  if (typeof ResizeObserver !== 'function' || !c.lt) return;
  let ant = null;
  const ro = new ResizeObserver(() => {
    if (c.destruida) return;
    const r = c.lt.getBoundingClientRect();
    if (!r.height) {
      ant = null;
      return;
    }
    const antes = ant;
    ant = { topo: r.top, alt: r.height };
    if (!antes || (antes.topo === r.top && antes.alt === r.height)) return;
    c.autoEm = Date.now();
    if (c.noFim) c.lt.scrollTop = c.lt.scrollHeight;
    else if (r.top !== antes.topo) c.lt.scrollTop += r.top - antes.topo;
  });
  ro.observe(c.lt);
  if (Array.isArray(c.desligar)) c.desligar.push(() => ro.disconnect());
}

/** Liga o modo celular numa conversa (idempotente). Chamado por ligarTopoConversa. */
export function ligarCelular(c, header) {
  if (!c || !c.raiz || c.n3aCel || !c.n3aTopo) return false;

  // nasce escondido: só aparece quando o CSS do celular já vale (ver garantirCssCelular)
  const bt = botao('', {
    classe: 'fantasma icone n3a-cel-mais',
    rotuloAria: 'Detalhes da conversa: modelo, ID, custo, contexto e acesso',
    title: 'Detalhes da conversa',
    'aria-expanded': 'false',
    'data-acao': 'detalhes-conversa',
    hidden: true,
  }, () => alternarGaveta(c));
  bt.append(icone('chevronBaixo'));
  const acoes = header && header.querySelector ? header.querySelector('.conv-acoes') : null;
  const antes = c.n3aTopo.btVista && c.n3aTopo.btVista.parentNode === acoes ? c.n3aTopo.btVista : c.btMenu;
  if (acoes && antes && antes.parentNode === acoes && typeof antes.before === 'function') antes.before(bt);
  else if (acoes) acoes.append(bt);
  else return false;

  // custo (o botão de uso some do topo no celular): pílula na faixa de identidade, dentro da gaveta
  const gastoTxt = h('span.n3a-cel-gasto-txt');
  const gasto = h('button.n3a-cel-gasto', {
    type: 'button',
    hidden: true,
    'data-acao': 'gasto-conversa',
    title: 'Ver contexto e gasto',
  }, gastoTxt);
  gasto.addEventListener('click', () => {
    if (typeof c.dialogoContexto === 'function') c.dialogoContexto();
  });
  const identSlot = c.n3aTopo.identSlot;
  if (identSlot && identSlot.parentNode && typeof identSlot.after === 'function') identSlot.after(gasto);
  else if (c.n3aTopo.identBar) c.n3aTopo.identBar.append(gasto);

  c.n3aCel = { bt, gasto, gastoTxt, chave: '', css: false };
  garantirCssCelular(() => {
    if (c.destruida || !c.n3aCel || c.n3aCel.bt !== bt) return;
    c.n3aCel.css = true;
    bt.hidden = false;
    espelharUso(c);
  });

  if (typeof c.atualizarUso === 'function') {
    const usoBase = c.atualizarUso.bind(c);
    c.atualizarUso = (...a) => {
      const r = usoBase(...a);
      espelharUso(c);
      return r;
    };
  }
  espelharUso(c);

  // Parar fica só com o ícone no celular: o nome vai no rótulo acessível
  if (c.btParar && !c.btParar.getAttribute('aria-label')) c.btParar.setAttribute('aria-label', 'Parar');

  // quem vai escrever quer a conversa à vista: a gaveta fecha quando a caixa ganha o foco
  if (c.texto && typeof c.texto.addEventListener === 'function') {
    c.texto.addEventListener('focus', () => {
      if (gavetaAberta(c)) alternarGaveta(c, false);
    });
  }

  ligarTeclado(c);
  ligarAncora(c);
  if (Array.isArray(c.desligar)) {
    c.desligar.push(() => {
      c.raiz.removeAttribute(ATR_GAVETA);
      c.raiz.removeAttribute(ATR_TECLADO);
    });
  }
  return true;
}

/**
 * Atualiza o botão da gaveta: com acesso total, o escudo fica à vista no topo mesmo com a gaveta
 * recolhida (o selo grande mora dentro dela). `criarIcone` vem do topo (sem import circular).
 */
export function atualizarCelular(c, { acessoTotal = false, criarIcone = null } = {}) {
  const cel = c && c.n3aCel;
  if (!cel) return false;
  const chave = acessoTotal ? 'total' : '';
  if (chave === cel.chave) return false;
  cel.chave = chave;
  cel.bt.classList.toggle('n3a-cel-alerta', acessoTotal);
  cel.bt.setAttribute('aria-label', acessoTotal
    ? 'Detalhes da conversa (Acesso total ligado): modelo, ID, custo, contexto e acesso'
    : 'Detalhes da conversa: modelo, ID, custo, contexto e acesso');
  limpar(cel.bt, acessoTotal && typeof criarIcone === 'function' ? criarIcone() : null, icone('chevronBaixo'));
  return true;
}
