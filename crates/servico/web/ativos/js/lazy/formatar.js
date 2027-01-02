// Parser seguro de formatação mínima (W-12, C-27, M-39).
// Analisa o texto do agente em uma árvore de dados simples e depois emite só
// nós de texto e elementos estáticos conhecidos. Nenhum HTML do texto é
// interpretado; links só para http:// e https://.
// Patch incremental por bloco no streaming para nunca zerar seleção de texto.

const RE_FENCE = /^\s{0,3}(`{3,}|~{3,})\s*([^`\s]*)\s*$/;
const RE_ITEM_UL = /^\s{0,3}[-*+]\s+(.*)$/;
const RE_ITEM_OL = /^\s{0,3}(\d{1,9})[.)]\s+(.*)$/;
const RE_TITULO = /^\s{0,3}#{1,6}\s+(.*)$/;

const estadosRender = new WeakMap();

/** Esquemas aceitos para links clicáveis. */
export function urlSegura(bruto) {
  if (typeof bruto !== 'string') return null;
  const s = bruto.trim();
  if (!/^https?:\/\//i.test(s)) return null;
  // nada de espaços, controles ou aspas dentro da URL
  if (/[\s\u0000-\u001f\u007f"'<>`\\]/.test(s)) return null;
  try {
    const u = new URL(s);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    return u.href;
  } catch {
    return null;
  }
}

/** Texto → blocos: {tipo:'p'|'titulo', inl} | {tipo:'ul'|'ol', itens:[inl]} | {tipo:'codigo', lang, texto} */
export function analisar(texto) {
  const linhas = String(texto ?? '').replace(/\r\n?/g, '\n').split('\n');
  const blocos = [];
  let i = 0;
  while (i < linhas.length) {
    const linha = linhas[i];
    const f = RE_FENCE.exec(linha);
    if (f) {
      const cerca = f[1];
      const corpo = [];
      i++;
      while (i < linhas.length && !(linhas[i].trim().startsWith(cerca[0].repeat(cerca.length)) && linhas[i].trim().replace(/[`~]/g, '') === '')) {
        corpo.push(linhas[i]);
        i++;
      }
      i++; // pula a cerca de fechamento (ou o fim do texto, em streaming)
      blocos.push({ tipo: 'codigo', lang: f[2] || '', texto: corpo.join('\n') });
      continue;
    }
    if (!linha.trim()) {
      i++;
      continue;
    }
    if (RE_ITEM_UL.test(linha) || RE_ITEM_OL.test(linha)) {
      const ordenada = !RE_ITEM_UL.test(linha);
      const re = ordenada ? RE_ITEM_OL : RE_ITEM_UL;
      const itens = [];
      while (i < linhas.length && re.test(linhas[i])) {
        const m = re.exec(linhas[i]);
        itens.push(inline(ordenada ? m[2] : m[1]));
        i++;
      }
      blocos.push({ tipo: ordenada ? 'ol' : 'ul', itens });
      continue;
    }
    const t = RE_TITULO.exec(linha);
    if (t) {
      blocos.push({ tipo: 'titulo', inl: inline(t[1]) });
      i++;
      continue;
    }
    const par = [];
    while (
      i < linhas.length &&
      linhas[i].trim() &&
      !RE_FENCE.test(linhas[i]) &&
      !RE_ITEM_UL.test(linhas[i]) &&
      !RE_ITEM_OL.test(linhas[i]) &&
      !RE_TITULO.test(linhas[i])
    ) {
      par.push(linhas[i]);
      i++;
    }
    const inl = [];
    par.forEach((l, k) => {
      if (k > 0) inl.push({ t: 'br' });
      inl.push(...inline(l));
    });
    blocos.push({ tipo: 'p', inl });
  }
  return blocos;
}

/** Trecho de uma linha → nós inline: texto, código, link, forte. */
export function inline(s) {
  const out = [];
  let buf = '';
  const flush = () => {
    if (buf) out.push({ t: 'texto', v: buf });
    buf = '';
  };
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === '`') {
      const fim = s.indexOf('`', i + 1);
      if (fim > i) {
        flush();
        out.push({ t: 'code', v: s.slice(i + 1, fim) });
        i = fim + 1;
        continue;
      }
    }
    if (c === '*' && s[i + 1] === '*') {
      const fim = s.indexOf('**', i + 2);
      if (fim > i + 2) {
        flush();
        out.push({ t: 'forte', v: s.slice(i + 2, fim) });
        i = fim + 2;
        continue;
      }
    }
    if (c === '[') {
      const m = /^\[([^\]\n]{1,500})\]\(([^()\s]{1,2048})\)/.exec(s.slice(i));
      if (m) {
        const href = urlSegura(m[2]);
        if (href) {
          flush();
          out.push({ t: 'link', href, v: m[1] });
        } else {
          buf += m[0]; // esquema não permitido: fica como texto puro
        }
        i += m[0].length;
        continue;
      }
    }
    if ((c === 'h' || c === 'H') && /^https?:\/\//i.test(s.slice(i, i + 8))) {
      const m = /^https?:\/\/[^\s<>"'`]+/i.exec(s.slice(i));
      if (m) {
        let url = m[0].replace(/[.,;:!?)\]]+$/, '');
        const href = urlSegura(url);
        if (href) {
          flush();
          out.push({ t: 'link', href, v: url });
          i += url.length;
          continue;
        }
      }
    }
    buf += c;
    i++;
  }
  flush();
  return out;
}

function emitirInline(pai, nos) {
  for (const n of nos) {
    if (n.t === 'texto') pai.append(document.createTextNode(n.v));
    else if (n.t === 'br') pai.append(document.createElement('br'));
    else if (n.t === 'code') {
      const c = document.createElement('code');
      c.textContent = n.v;
      pai.append(c);
    } else if (n.t === 'forte') {
      const b = document.createElement('strong');
      b.textContent = n.v;
      pai.append(b);
    } else if (n.t === 'link') {
      const a = document.createElement('a');
      a.setAttribute('href', n.href);
      a.setAttribute('target', '_blank');
      a.setAttribute('rel', 'noopener noreferrer');
      a.textContent = n.v;
      pai.append(a);
    }
  }
}

/** Bloco de código com botão Copiar (W-22). */
export function blocoCodigo(texto, lang) {
  const caixa = document.createElement('div');
  caixa.className = 'codigo-bloco';
  const cab = document.createElement('div');
  cab.className = 'codigo-cab';
  const rot = document.createElement('span');
  rot.textContent = lang || 'código';
  const pre = document.createElement('pre');
  const code = document.createElement('code');
  code.textContent = texto;
  pre.append(code);
  const bt = document.createElement('button');
  bt.type = 'button';
  bt.className = 'botao fantasma pequeno';
  bt.textContent = 'Copiar';
  bt.addEventListener('click', () => {
    const atual = code.textContent;
    const fim = () => {
      bt.textContent = 'Copiado';
      setTimeout(() => (bt.textContent = 'Copiar'), 1500);
    };
    try {
      const p = navigator.clipboard && navigator.clipboard.writeText(atual);
      if (p && p.then) p.then(fim, () => (bt.textContent = 'Não copiou'));
      else fim();
    } catch {
      bt.textContent = 'Não copiou';
    }
  });
  cab.append(rot, bt);
  caixa.append(cab, pre);
  return caixa;
}

const noIgual = (a, b) => a && b && a.t === b.t && a.v === b.v && a.href === b.href;

function assinaturaInline(inl) {
  let s = '';
  for (let i = 0; i < inl.length; i++) {
    const n = inl[i];
    if (i) s += '\u0001';
    s += `${n.t}:${n.v || ''}:${n.href || ''}`;
  }
  return s;
}

function assinaturaBloco(b) {
  if (b.tipo === 'codigo') return `c:${b.lang}\u0000${b.texto}`;
  if (b.tipo === 'ul' || b.tipo === 'ol') return `${b.tipo}:${b.itens.map(assinaturaInline).join('\u0002')}`;
  return `${b.tipo}:${assinaturaInline(b.inl)}`;
}

function montarBloco(b) {
  if (b.tipo === 'codigo') return blocoCodigo(b.texto, b.lang);
  if (b.tipo === 'ul' || b.tipo === 'ol') {
    const l = document.createElement(b.tipo);
    for (const it of b.itens) {
      const li = document.createElement('li');
      emitirInline(li, it);
      l.append(li);
    }
    return l;
  }
  const p = document.createElement('p');
  if (b.tipo === 'titulo') {
    const s = document.createElement('strong');
    emitirInline(s, b.inl);
    p.append(s);
  } else emitirInline(p, b.inl);
  return p;
}

function atualizarInlineEmLugar(cont, antInl, novInl) {
  if (cont.childNodes.length === antInl.length) {
    let p = 0;
    while (p < antInl.length && p < novInl.length && noIgual(antInl[p], novInl[p])) p++;
    if (p === antInl.length) {
      emitirInline(cont, novInl.slice(p));
      return true;
    }
    if (p === antInl.length - 1 && antInl[p].t === 'texto' && novInl[p] && novInl[p].t === 'texto' && novInl[p].v.startsWith(antInl[p].v)) {
      const noTexto = cont.childNodes[p];
      if (noTexto && noTexto.nodeType === 3) {
        if (typeof noTexto.appendData === 'function') noTexto.appendData(novInl[p].v.slice(antInl[p].v.length));
        else noTexto.data = novInl[p].v;
        if (novInl.length > p + 1) emitirInline(cont, novInl.slice(p + 1));
        return true;
      }
    }
  }
  cont.replaceChildren();
  emitirInline(cont, novInl);
  return true;
}

function atualizarBlocoEmLugar(ant, b) {
  if (ant.tipo !== b.tipo) return false;
  if (b.tipo === 'codigo') {
    const code = ant.el.querySelector('code');
    if (!code) return false;
    const rot = ant.el.querySelector('.codigo-cab span');
    const langTxt = b.lang || 'código';
    if (rot && rot.textContent !== langTxt) rot.textContent = langTxt;
    const atual = code.textContent;
    if (atual !== b.texto) {
      if (b.texto.startsWith(atual) && code.lastChild && code.lastChild.nodeType === 3) {
        const delta = b.texto.slice(atual.length);
        if (typeof code.lastChild.appendData === 'function') code.lastChild.appendData(delta);
        else code.lastChild.data += delta;
      } else {
        code.textContent = b.texto;
      }
    }
    return true;
  }
  if (b.tipo === 'p' || b.tipo === 'titulo') {
    if (b.tipo === 'p' && b.inl.some((n) => n.t === 'br') && b.inl.some((n) => n.t === 'texto' && n.v.includes('|'))) {
      return false;
    }
    const cont = b.tipo === 'titulo' ? ant.el.firstChild : ant.el;
    if (!cont) return false;
    return atualizarInlineEmLugar(cont, ant.bloco.inl, b.inl);
  }
  if (b.tipo === 'ul' || b.tipo === 'ol') {
    const lis = ant.el.childNodes;
    const antItens = ant.bloco.itens;
    if (lis.length !== antItens.length) return false;
    const min = Math.min(antItens.length, b.itens.length);
    for (let i = 0; i < min; i++) {
      if (assinaturaInline(antItens[i]) !== assinaturaInline(b.itens[i])) {
        atualizarInlineEmLugar(lis[i], antItens[i], b.itens[i]);
      }
    }
    for (let i = antItens.length - 1; i >= b.itens.length; i--) lis[i].remove();
    for (let i = antItens.length; i < b.itens.length; i++) {
      const li = document.createElement('li');
      emitirInline(li, b.itens[i]);
      ant.el.append(li);
    }
    return true;
  }
  return false;
}

function filhosBatem(alvo, prev) {
  if (!prev || alvo.childNodes.length !== prev.length) return false;
  for (let i = 0; i < prev.length; i++) if (alvo.childNodes[i] !== prev[i].el) return false;
  return true;
}

/** Renderiza o texto formatado dentro de `alvo` com patch incremental por bloco no streaming. */
export function renderizar(alvo, texto) {
  const blocos = analisar(texto);
  const prev = estadosRender.get(alvo);
  if (filhosBatem(alvo, prev)) {
    const novoEstado = [];
    const comum = Math.min(prev.length, blocos.length);
    for (let i = 0; i < comum; i++) {
      const b = blocos[i];
      const assin = assinaturaBloco(b);
      if (prev[i].assin === assin) {
        novoEstado.push(prev[i]);
        continue;
      }
      if (atualizarBlocoEmLugar(prev[i], b)) {
        novoEstado.push({ tipo: b.tipo, assin, el: prev[i].el, bloco: b });
      } else {
        const el = montarBloco(b);
        if (typeof prev[i].el.replaceWith === 'function') prev[i].el.replaceWith(el);
        else {
          const frag = document.createDocumentFragment();
          const completos = blocos.map((bl) => ({ tipo: bl.tipo, assin: assinaturaBloco(bl), el: montarBloco(bl), bloco: bl }));
          for (const r of completos) frag.append(r.el);
          alvo.replaceChildren(frag);
          estadosRender.set(alvo, completos);
          return alvo;
        }
        novoEstado.push({ tipo: b.tipo, assin, el, bloco: b });
      }
    }
    for (let i = prev.length - 1; i >= blocos.length; i--) prev[i].el.remove();
    for (let i = comum; i < blocos.length; i++) {
      const b = blocos[i];
      const el = montarBloco(b);
      alvo.append(el);
      novoEstado.push({ tipo: b.tipo, assin: assinaturaBloco(b), el, bloco: b });
    }
    estadosRender.set(alvo, novoEstado);
    return alvo;
  }

  const frag = document.createDocumentFragment();
  const registros = [];
  for (const b of blocos) {
    const el = montarBloco(b);
    frag.append(el);
    registros.push({ tipo: b.tipo, assin: assinaturaBloco(b), el, bloco: b });
  }
  alvo.replaceChildren(frag);
  estadosRender.set(alvo, registros);
  return alvo;
}
