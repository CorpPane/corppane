// DOM mínimo em Node para testar os módulos de web/ que montam nós
// (formatar.js, revelar.js, avatar.js, ferramenta.js, dialogos.js e a Conversa).
// Só o necessário: createElement, createTextNode, createDocumentFragment,
// atributos, classes, textContent, append/replaceChildren/after/remove,
// isConnected (até document.body), foco (document.activeElement; remover um nó
// com foco devolve o foco ao <body>, como no navegador), closest/contains,
// <dialog> (showModal/close + evento close) e <canvas> com contexto 2D que
// conta pinturas. Qualquer tentativa de usar innerHTML/outerHTML/
// insertAdjacentHTML ou `style` falha o teste na hora.

let docAtual = null; // document falso instalado (para foco)

class NoFalso {
  constructor(tipo) {
    this.nodeType = tipo;
    this.parentNode = null;
    this.childNodes = [];
  }
  get isConnected() {
    for (let n = this; n; n = n.parentNode) if (n._raiz) return true;
    return false;
  }
  get firstChild() {
    return this.childNodes[0] || null;
  }
  get lastChild() {
    return this.childNodes[this.childNodes.length - 1] || null;
  }
  contains(n) {
    for (let x = n; x; x = x.parentNode) if (x === this) return true;
    return false;
  }
  _soltar() {
    if (docAtual && docAtual.activeElement && this.contains(docAtual.activeElement)) docAtual.activeElement = docAtual.body;
    if (this.parentNode) {
      const i = this.parentNode.childNodes.indexOf(this);
      if (i >= 0) this.parentNode.childNodes.splice(i, 1);
      this.parentNode = null;
    }
  }
  append(...filhos) {
    for (const f of filhos) {
      if (f instanceof FragmentoFalso) {
        for (const g of [...f.childNodes]) this.append(g);
        continue;
      }
      const n = typeof f === 'string' ? new TextoFalso(f) : f;
      n._soltar();
      n.parentNode = this;
      this.childNodes.push(n);
    }
  }
  replaceChildren(...filhos) {
    for (const c of [...this.childNodes]) c._soltar();
    this.append(...filhos);
  }
  remove() {
    this._soltar();
  }
  get textContent() {
    return this.childNodes.map((c) => c.textContent).join('');
  }
  set textContent(v) {
    this.replaceChildren();
    if (v !== '' && v !== null && v !== undefined) this.append(new TextoFalso(String(v)));
  }
}

export class TextoFalso extends NoFalso {
  constructor(t) {
    super(3);
    this.data = t;
  }
  get textContent() {
    return this.data;
  }
  set textContent(v) {
    this.data = String(v);
  }
}

export class FragmentoFalso extends NoFalso {
  constructor() {
    super(11);
  }
}

const proibido = (nome) => () => {
  throw new Error(`API proibida usada no teste: ${nome}`);
};

export class ElementoFalso extends NoFalso {
  constructor(tag) {
    super(1);
    this.tagName = String(tag).toUpperCase();
    this.attrs = new Map();
    this.ouvintes = {};
    this.propriedades = {};
    const lista = () => (this.getAttribute('class') || '').split(/\s+/).filter(Boolean);
    this.classList = {
      add: (...c) => this.setAttribute('class', [...new Set([...lista(), ...c])].join(' ')),
      remove: (...c) => this.setAttribute('class', lista().filter((x) => !c.includes(x)).join(' ')),
      contains: (c) => lista().includes(c),
      toggle: (c, forcar) => {
        const tem = lista().includes(c);
        const quer = forcar === undefined ? !tem : !!forcar;
        if (quer && !tem) this.classList.add(c);
        if (!quer && tem) this.classList.remove(c);
        return quer;
      },
    };
    for (const nome of ['innerHTML', 'outerHTML']) Object.defineProperty(this, nome, { get: proibido(nome), set: proibido(nome) });
    this.insertAdjacentHTML = proibido('insertAdjacentHTML');
    Object.defineProperty(this, 'style', { get: proibido('element.style'), set: proibido('element.style') });
  }
  get children() {
    return this.childNodes.filter((c) => c.nodeType === 1);
  }
  get className() {
    return this.getAttribute('class') || '';
  }
  set className(v) {
    this.setAttribute('class', String(v));
  }
  get id() {
    return this.getAttribute('id') || '';
  }
  set id(v) {
    this.setAttribute('id', String(v));
  }
  setAttribute(k, v) {
    if (String(k).toLowerCase() === 'style') throw new Error('setAttribute("style") proibido (W-11)');
    this.attrs.set(String(k), String(v));
  }
  getAttribute(k) {
    return this.attrs.has(k) ? this.attrs.get(k) : null;
  }
  hasAttribute(k) {
    return this.attrs.has(k);
  }
  removeAttribute(k) {
    this.attrs.delete(k);
  }
  addEventListener(ev, fn) {
    (this.ouvintes[ev] ||= []).push(fn);
  }
  dispatch(ev, dados = {}) {
    const evento = { type: ev, currentTarget: this, target: this, defaultPrevented: false, preventDefault() { evento.defaultPrevented = true; }, stopPropagation() {}, ...dados };
    for (const fn of this.ouvintes[ev] || []) fn(evento);
    return evento;
  }
  focus() {
    if (docAtual && this.isConnected) docAtual.activeElement = this;
  }
  blur() {
    if (docAtual && docAtual.activeElement === this) docAtual.activeElement = docAtual.body;
  }
  replaceWith(n) {
    const pai = this.parentNode;
    if (!pai) return;
    const i = pai.childNodes.indexOf(this);
    n._soltar();
    n.parentNode = pai;
    pai.childNodes.splice(i, 1, n);
    this.parentNode = null;
  }
  /**
   * Seletores simples: "tag", ".classe", "tag.classe", com um "[atributo]" ou
   * '[atributo="valor"]' opcional no fim. Outros seletores não casam.
   * "[hidden]" também casa com a propriedade el.hidden = true.
   */
  _casa(sel) {
    const m = /^([\w-]*)((?:\.[\w-]+)*)(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(sel);
    if (!m) return false;
    const [, tag, cls, at, val] = m;
    if (tag && this.tagName !== tag.toUpperCase()) return false;
    if (cls && !cls.slice(1).split('.').every((k) => this.classList.contains(k))) return false;
    if (at) {
      if (at === 'hidden' && val === undefined) return this.hidden === true || this.hasAttribute('hidden');
      if (!this.hasAttribute(at)) return false;
      if (val !== undefined && this.getAttribute(at) !== val) return false;
    }
    return true;
  }
  closest(sel) {
    for (let n = this; n && n.nodeType === 1; n = n.parentNode) if (n._casa(sel)) return n;
    return null;
  }
  // <dialog>
  showModal() {
    this.open = true;
    this.setAttribute('open', '');
  }
  close(valor) {
    if (!this.open) return;
    this.open = false;
    this.removeAttribute('open');
    if (valor !== undefined) this.returnValue = valor;
    this.dispatch('close');
  }
  after(...nos) {
    const pai = this.parentNode;
    if (!pai) return;
    let i = pai.childNodes.indexOf(this) + 1;
    for (const n of nos) {
      const lista = n instanceof FragmentoFalso ? [...n.childNodes] : [n];
      for (const m of lista) {
        m._soltar();
        m.parentNode = pai;
        pai.childNodes.splice(i++, 0, m);
      }
    }
  }
  querySelectorAll(sel) {
    // seletores simples (ver _casa)
    const out = [];
    const andar = (el) => {
      for (const c of el.children) {
        if (c._casa(sel)) out.push(c);
        andar(c);
      }
    };
    andar(this);
    return out;
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  getContext(_tipo, opcoes) {
    if (this.tagName !== 'CANVAS') return null;
    if (!this._ctx) {
      const el = this;
      el.pinturas = 0;
      el.contextoOpcoes = opcoes || null;
      el.copias = [];
      this._ctx = {
        fillStyle: '', globalAlpha: 1, imageSmoothingEnabled: true,
        save() {}, restore() {}, setTransform() {}, fillRect() {},
        clearRect() {
          el.pinturas++; // desenhar() limpa uma vez por quadro
        },
        drawImage(origem, x, y, w, hh) {
          // cópia do quadro mestre: conta como uma pintura deste canvas
          el.pinturas++;
          el.copias.push({ origem, x, y, w, h: hh, suave: this.imageSmoothingEnabled });
          if (el.copias.length > 8) el.copias.shift();
        },
      };
    }
    return this._ctx;
  }
}

/** Instala `document` falso no escopo global e devolve uma função para remover. */
export function instalarDomFalso() {
  const html = new ElementoFalso('html');
  html._raiz = true;
  const body = new ElementoFalso('body');
  html.append(body);
  const doc = {
    createElement: (t) => new ElementoFalso(t),
    createElementNS: (_ns, t) => new ElementoFalso(t),
    createTextNode: (t) => new TextoFalso(String(t)),
    createDocumentFragment: () => new FragmentoFalso(),
    addEventListener() {},
    removeEventListener() {},
    documentElement: html,
    body,
    activeElement: body,
    hidden: false,
    querySelector: (sel) => html.querySelector(sel),
    querySelectorAll: (sel) => html.querySelectorAll(sel),
    getElementById: (id) => html.querySelector(`[id="${id}"]`),
    write: proibido('document.write'),
  };
  const antes = globalThis.document;
  const antesNode = globalThis.Node;
  const antesDoc = docAtual;
  globalThis.document = doc;
  globalThis.Node = NoFalso; // dom.js usa `instanceof Node`
  docAtual = doc;
  return () => {
    docAtual = antesDoc;
    if (antes === undefined) delete globalThis.document;
    else globalThis.document = antes;
    if (antesNode === undefined) delete globalThis.Node;
    else globalThis.Node = antesNode;
  };
}

/** Percorre todos os elementos de uma árvore. */
export function* elementos(raiz) {
  for (const c of raiz.childNodes) {
    if (c.nodeType === 1) {
      yield c;
      yield* elementos(c);
    }
  }
}
