// Onde a pessoa estava (Leo, #105383): a Caixa e o Por ti voltavam ao topo sozinhos. Duas causas:
// 1. Remontar o palco das abas troca a moldura que rola (`.aba-palco-corpo`, de 1024 px para cima) e tira
//    a vista do documento por um instante (abaixo de 1024 px quem rola é a página). Remonta quando uma
//    conversa fica lida ou não lida (`sessao-prefs`), quando o navegador interno repete o título da aba,
//    quando a janela muda de largura e na volta a uma aba.
// 2. Trocar os cartões com `replaceChildren` (ou esvaziar e refazer o contêiner) tira da página até os
//    que ficam. Com o foco num deles (responder escrevendo, descartar), o navegador mede a página no meio
//    da troca, com a lista pela metade, e corta a rolagem.
// Aqui, sem 1 byte no pacote inicial: a rolagem de cada aba volta depois de remontar (como num navegador),
// junto com o foco; título igual não remonta; as listas trocam no lugar (o que fica não sai da página);
// e, no Por ti, o cartão à vista volta ao mesmo ponto da tela depois de cada desenho.
// CSP C-8 / Trusted Types: nenhum HTML, só nós e propriedades de rolagem.

import { GerenciadorAbas } from '../abas.js';
import { vistaVisivel } from '../estado.js';
import { txt } from '../util.js';

const ehNo = (n) => !!n && typeof n === 'object' && typeof n.nodeType === 'number' && n.nodeType !== 11;

/** Deixa os filhos de `pai` iguais a `nos`: o novo entra no lugar, o que sai sai no fim, o que fica não se mexe. */
export function trocarFilhos(pai, nos) {
  const fica = new Set(nos);
  const filhos = pai.childNodes;
  let i = 0;
  for (const n of nos) {
    while (i < filhos.length && !fica.has(filhos[i])) i++;
    if (filhos[i] !== n) pai.insertBefore(n, filhos[i] || null);
    i++;
  }
  for (const c of [...filhos]) if (!fica.has(c)) c.remove();
  return pai;
}

/** `lista.replaceChildren(...nós)` passa a trocar no lugar; vazio, texto ou fragmento seguem como antes. */
export function listaNoLugar(lista) {
  if (!lista || lista.__noLugar || typeof lista.insertBefore !== 'function') return lista;
  const orig = lista.replaceChildren;
  lista.__noLugar = true;
  lista.replaceChildren = function replaceChildrenNoLugar(...nos) {
    if (!nos.length || !nos.every(ehNo)) return orig.apply(this, nos);
    trocarFilhos(this, nos);
  };
  return lista;
}

/**
 * Roda `fn` (um desenho que esvazia `pai` e o refaz: `limpar`, `replaceChildren`, `append`) anotando o que
 * entra e, no fim, troca no lugar. Durante `fn` o contêiner ainda mostra o de antes.
 */
export function desenharNoLugar(pai, fn) {
  if (!pai || typeof pai.insertBefore !== 'function') return fn();
  const proprios = ['replaceChildren', 'append'].filter((k) => Object.prototype.hasOwnProperty.call(pai, k)).map((k) => [k, pai[k]]);
  const rc = pai.replaceChildren;
  const ap = pai.append;
  let novos = null;
  pai.replaceChildren = (...nos) => { novos = nos; };
  pai.append = (...nos) => { (novos ||= [...pai.childNodes]).push(...nos); };
  try {
    return fn();
  } finally {
    delete pai.replaceChildren;
    delete pai.append;
    for (const [k, f] of proprios) pai[k] = f;
    if (novos) {
      if (novos.every(ehNo)) trocarFilhos(pai, novos);
      else {
        rc.call(pai);
        ap.apply(pai, novos);
      }
    }
  }
}

/** Atributo que diz qual é o cartão (o mesmo item redesenhado pode vir num elemento novo). */
const CHAVES = ['data-duvida', 'data-duvida-n3a', 'data-pedido', 'data-sessao', 'data-item-coord', 'data-envio', 'data-esperando-ok-item'];

function pagina() {
  return typeof document !== 'undefined' ? document.scrollingElement || document.documentElement || null : null;
}

/** Quem rola a vista: a moldura da aba (de 1024 px para cima) se tiver o que rolar; senão a página. */
function rolador(raiz) {
  const m = typeof raiz.closest === 'function' ? raiz.closest('.aba-palco-corpo') : null;
  if (m && m.scrollHeight > m.clientHeight + 1) return m;
  return pagina();
}

function chaveDo(li) {
  for (const k of CHAVES) {
    const el = li.hasAttribute(k) ? li : li.querySelector(`[${k}]`);
    if (el) return [k, el.getAttribute(k)];
  }
  return null;
}

/**
 * Antes de desenhar: quem rola, quanto, e o cartão de referência com a altura dele na tela: o que tem o
 * foco, se está à vista; senão o primeiro à vista, se a pessoa já desceu além do começo da lista (vendo o
 * cabeçalho, basta a mesma rolagem, e o que chega no topo aparece). Null sem desenho (escondida, ou DOM de teste).
 */
export function lugarNaTela(raiz, corpo) {
  if (typeof document === 'undefined' || !raiz || !corpo || !vistaVisivel(raiz)) return null;
  const r = rolador(raiz);
  if (!r || typeof r.getBoundingClientRect !== 'function') return null;
  const pg = r === pagina();
  const topo = pg ? 0 : r.getBoundingClientRect().top;
  const fim = pg ? (window.innerHeight || 0) : r.getBoundingClientRect().bottom;
  const itens = [...corpo.querySelectorAll('.lista > li')];
  const ae = document.activeElement;
  const comFoco = ae && ae !== document.body ? itens.find((li) => li.contains(ae)) : null;
  const aVista = (li) => {
    const b = li.getBoundingClientRect();
    return b.height > 0 && b.bottom > topo + 1 && b.top < fim - 1;
  };
  let li = comFoco && aVista(comFoco) ? comFoco : null;
  if (!li && corpo.getBoundingClientRect().top <= topo + 1) li = itens.find(aVista) || null;
  return { r, rol: r.scrollTop, corpo, li, y: li ? li.getBoundingClientRect().top : 0, chave: li ? chaveDo(li) : null };
}

/** Depois de desenhar: o mesmo cartão no mesmo ponto da tela; sem ele, a mesma rolagem. */
export function voltarAoLugar(l) {
  if (!l || !l.r.isConnected || !l.corpo.isConnected) return;
  let li = l.li && l.corpo.contains(l.li) ? l.li : null;
  if (!li && l.chave) {
    const [k, val] = l.chave;
    for (const el of l.corpo.querySelectorAll(`.lista > li [${k}], .lista > li[${k}]`)) {
      if (el.getAttribute(k) === val) {
        li = el.closest('.lista > li');
        break;
      }
    }
  }
  if (li && li.getBoundingClientRect().height > 0) {
    const d = li.getBoundingClientRect().top - l.y;
    if (Math.abs(d) >= 1) l.r.scrollTop += d;
  } else if (Math.abs(l.r.scrollTop - l.rol) >= 1) {
    l.r.scrollTop = l.rol;
  }
}

// ── Abas: rolagem por aba e foco ────────────────────────────────────────────────────────────────────

/** Escondida (fora do desenho) a moldura lê 0: não apaga o que já se sabia dela. */
function desenhada(el) {
  return typeof el.getClientRects !== 'function' || el.getClientRects().length > 0;
}

/** Moldura e aba à vista de cada painel (a aba vem da faixa do mesmo painel, a que está marcada ativa). */
function molduras(raiz) {
  const out = [];
  for (const sec of raiz.querySelectorAll('section.painel-aba')) {
    const nav = sec.querySelector('.aba-nav.ativa[data-aba-id]');
    const corpo = sec.querySelector('.aba-palco-corpo');
    if (nav && corpo) out.push([nav.getAttribute('data-aba-id'), corpo]);
  }
  return out;
}

export function criarTela() {
  const rolagens = new Map(); // aba.id -> { topo, esq, doc }
  return {
    rolagens,
    limpar() {
      rolagens.clear();
    },

    /** Antes de remontar: a rolagem de cada aba à vista e o campo com foco (ou null). */
    guardar(raiz) {
      const pg = pagina();
      const ms = molduras(raiz);
      for (const [id, el] of ms) {
        if (!desenhada(el)) continue;
        rolagens.set(id, {
          topo: el.scrollTop || 0,
          esq: el.scrollLeft || 0,
          // a página só é de uma aba quando ela está sozinha no palco; dividido, rola cada moldura
          doc: ms.length === 1 && pg ? pg.scrollTop || 0 : 0,
        });
      }
      const ae = typeof document !== 'undefined' ? document.activeElement : null;
      if (!ae || ae === document.body || !raiz.contains(ae)) return null;
      let s0 = null;
      let s1 = null;
      try {
        if (typeof ae.selectionStart === 'number') {
          s0 = ae.selectionStart;
          s1 = ae.selectionEnd;
        }
      } catch { /* campo sem seleção */ }
      return { foco: ae, s0, s1 };
    },

    /** Depois de remontar: cada aba à vista volta onde estava (a nunca vista, ao topo) e o foco volta ao campo. */
    restaurar(raiz, t) {
      const pg = pagina();
      const ms = molduras(raiz);
      for (const [id, el] of ms) {
        const r = rolagens.get(id);
        if (r && r.topo > 0 && el.scrollTop !== r.topo) el.scrollTop = r.topo;
        if (r && r.esq > 0 && el.scrollLeft !== r.esq) el.scrollLeft = r.esq;
        if (ms.length === 1 && pg) {
          const alvo = r ? r.doc : 0;
          if ((pg.scrollTop || 0) !== alvo) pg.scrollTop = alvo;
        }
      }
      const f = t && t.foco;
      if (!f || !f.isConnected || !raiz.contains(f) || typeof f.focus !== 'function') return;
      const ae = document.activeElement;
      if (ae && ae !== document.body && ae !== f) return; // outro pegou o foco no meio: não toma de volta
      if (ae !== f) f.focus({ preventScroll: true });
      if (t.s0 !== null && t.s1 !== null && typeof f.setSelectionRange === 'function') {
        try { f.setSelectionRange(t.s0, t.s1); } catch { /* campo sem seleção */ }
      }
    },
  };
}

const telas = new WeakMap();

/** A tela (rolagens guardadas) de um gerenciador de abas. */
export function telaDe(g) {
  let t = telas.get(g);
  if (!t) telas.set(g, (t = criarTela()));
  return t;
}

/** Liga o lugar na tela ao gerenciador de abas (uma vez; envolve o protótipo, o pacote inicial fica igual). */
export function ligarLugarNaTela() {
  const P = GerenciadorAbas.prototype;
  if (P.__lugarNaTela) return false;
  P.__lugarNaTela = true;
  const render = P.render;
  P.render = function renderNoLugar() {
    if (!this.raiz) return render.call(this);
    const tela = telaDe(this);
    const t = tela.guardar(this.raiz);
    render.call(this);
    tela.restaurar(this.raiz, t);
    // aba fechada não fica com rolagem guardada (o guardar acima ainda a via no palco)
    const vivas = new Set(this.todasAbas().map((x) => x.aba.id));
    for (const id of tela.rolagens.keys()) if (!vivas.has(id)) tela.rolagens.delete(id);
  };
  const titulo = P.definirTituloAba;
  P.definirTituloAba = function definirTituloSemRemontar(abaId, novo) {
    // o navegador interno e o terminal repetem o título a cada atualização: igual, não remonta
    const ach = novo ? this.todasAbas().find((x) => x.aba.id === abaId) : null;
    if (ach && ach.aba.titulo === txt(novo).slice(0, 80)) return;
    return titulo.call(this, abaId, novo);
  };
  const limparTudo = P.limparTudoParaTroca;
  P.limparTudoParaTroca = function limparTudoELugar() {
    telaDe(this).limpar();
    return limparTudo.call(this);
  };
  return true;
}
