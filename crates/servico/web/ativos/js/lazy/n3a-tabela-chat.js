// Tabela na resposta do chat e cópia que cola certo (#105381), sem 1 byte no pacote inicial.
// O formatar.js (pacote inicial, sem folga no orçamento C-33) não monta tabela: as linhas
// `| a | b |` de uma tabela GFM chegam como linhas de um <p> separadas por <br>. Este pós-processador
// troca esse trecho do <p> por <div.md-tabela-chat> (barra "tabela · Copiar" + <table.md-tabela>),
// movendo para as células os mesmos nós inline do formatar.js (code, strong, link).
// A cópia (botão Copiar e Ctrl+C de um trecho com tabela) leva dois formatos: text/plain com as
// colunas separadas por tabulação (a planilha abre em células) e text/html com a <table> sem
// estilo (Docs, Sheets, Excel e Notion colam como tabela).
// CSP C-8 / Trusted Types: só DOM e textContent; nenhum estilo inline. O HTML da cópia é texto
// escapado que vai só para a área de transferência, nunca para o DOM.

import { h, botao } from '../dom.js';

/** Linha separadora GFM: só `|`, `-`, `:` e espaço, pelo menos um `-` por coluna (o `|` obrigatório é conferido em `acharTabela`). */
const RE_SEP = /^[ \t]*\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$/;
const PULAR_CLASSES = ['n3a-arq-acoes', 'md-tabela-cab', 'codigo-cab'];
const PULAR_TAGS = new Set(['BUTTON', 'SVG', 'SCRIPT', 'STYLE', 'TEMPLATE', 'INPUT', 'TEXTAREA', 'SELECT', 'AUDIO', 'VIDEO', 'IMG', 'CANVAS']);
const BLOCO = new Set(['DIV', 'UL', 'OL', 'LI', 'PRE', 'TABLE', 'THEAD', 'TBODY', 'TFOOT', 'BLOCKQUOTE', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'DETAILS', 'SUMMARY', 'SECTION', 'ARTICLE', 'HEADER', 'FOOTER', 'FIGURE', 'NAV', 'ASIDE', 'DL', 'DT', 'DD', 'HR']);
const HTML_MANTER = new Set(['P', 'DIV', 'UL', 'OL', 'LI', 'PRE', 'CODE', 'STRONG', 'B', 'EM', 'I', 'DEL', 'S', 'A', 'TABLE', 'THEAD', 'TBODY', 'TR', 'TH', 'TD', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'BLOCKQUOTE']);
const ALIN_HTML = { centro: 'center', dir: 'right' };

/** Parágrafos já lidos sem tabela (o formatar.js recria os <p> a cada pedaço; nada muda num <p> lido). */
const semTabela = new WeakSet();

const tagDe = (no) => String((no && no.tagName) || '').toUpperCase();
const textoDe = (no) => (no.nodeType === 3 ? (no.data ?? no.textContent ?? '') : (no.textContent ?? ''));
const textoLinha = (nos) => nos.map(textoDe).join('');
const soEspaco = (cel) => cel.every((x) => typeof x === 'string' && !x.trim());

function temClasse(no, lista) {
  const cl = no.classList;
  return !!cl && lista.some((c) => cl.contains(c));
}

/** Corta os nós de uma linha nas barras `|` dos textos (`\|` é barra literal); elementos inline ficam inteiros. */
function cortarCelulas(nos) {
  const cels = [[]];
  for (const no of nos) {
    if (no.nodeType !== 3) {
      cels[cels.length - 1].push(no);
      continue;
    }
    const s = textoDe(no);
    let buf = '';
    for (let k = 0; k < s.length; k++) {
      if (s[k] === '\\' && s[k + 1] === '|') {
        buf += '|';
        k++;
      } else if (s[k] === '|') {
        if (buf) cels[cels.length - 1].push(buf);
        buf = '';
        cels.push([]);
      } else {
        buf += s[k];
      }
    }
    if (buf) cels[cels.length - 1].push(buf);
  }
  // barra de borda: a célula antes da 1ª barra e a depois da última só têm espaço
  if (cels.length > 1 && soEspaco(cels[0])) cels.shift();
  if (cels.length > 1 && soEspaco(cels[cels.length - 1])) cels.pop();
  return cels;
}

function alinhamento(cel) {
  const t = cel.join('').trim();
  if (t.startsWith(':') && t.endsWith(':')) return 'centro';
  if (t.endsWith(':')) return 'dir';
  return 'esq';
}

function montarCelula(tag, itens, alin) {
  const el = h(tag, alin !== 'esq' ? { 'data-alin': alin } : null);
  const nos = itens.map((x) => (typeof x === 'string' ? document.createTextNode(x) : x));
  // apara o espaço da borda da célula
  const pri = nos[0];
  if (pri && pri.nodeType === 3) pri.data = textoDe(pri).replace(/^\s+/, '');
  const ult = nos[nos.length - 1];
  if (ult && ult.nodeType === 3) ult.data = textoDe(ult).replace(/\s+$/, '');
  for (const no of nos) {
    if (no.nodeType === 3 && !textoDe(no)) continue;
    // `\|` dentro de `code` também vira barra (a tabela GFM tira o escape antes do inline)
    if (tagDe(no) === 'CODE' && textoDe(no).includes('\\|')) no.textContent = textoDe(no).split('\\|').join('|');
    el.append(no);
  }
  return el;
}

/** Linhas de um <p> do formatar.js: os nós entre cada <br>. */
function linhasDoParagrafo(p) {
  const linhas = [[]];
  for (const no of [...p.childNodes]) {
    if (tagDe(no) === 'BR') linhas.push([]);
    else linhas[linhas.length - 1].push(no);
  }
  return linhas;
}

/** Acha a 1ª tabela GFM em `linhas` a partir de `ini`: { i, fim, cab, alins } ou null. */
function acharTabela(linhas, ini) {
  for (let i = ini; i + 1 < linhas.length; i++) {
    const cabTxt = textoLinha(linhas[i]);
    if (!cabTxt.includes('|')) continue;
    const sep = linhas[i + 1];
    const sepTxt = textoLinha(sep);
    if (!sepTxt.includes('|') || !RE_SEP.test(sepTxt) || sep.some((n) => n.nodeType !== 3)) continue;
    const cab = cortarCelulas(linhas[i]);
    const sepCels = cortarCelulas(sep);
    if (cab.length !== sepCels.length) continue;
    let fim = i + 2;
    while (fim < linhas.length && textoLinha(linhas[fim]).includes('|')) fim++;
    return { i, fim, cab, alins: sepCels.map(alinhamento) };
  }
  return null;
}

function montarTabela(linhas, achado) {
  const { cab, alins } = achado;
  const n = cab.length;
  const corpo = [];
  for (let k = achado.i + 2; k < achado.fim; k++) {
    const cels = cortarCelulas(linhas[k]);
    corpo.push(Array.from({ length: n }, (_, col) => cels[col] || []));
  }
  return caixaTabela(cab, corpo, alins);
}

/**
 * Caixa da tabela (barra "tabela · N linhas" + Copiar) a partir do conteúdo das células: `cab` e cada
 * linha de `corpo` são listas de células, e cada célula é uma lista de nós ou textos. Também usada
 * pelo markdown completo do chat (n3a-markdown-chat.js, #105544).
 */
export function caixaTabela(cab, corpo, alins) {
  const trs = corpo.map((cels) => h('tr', cels.map((c, col) => montarCelula('td', c, alins[col] || 'esq'))));
  const tabela = h('table.md-tabela',
    h('thead', h('tr', cab.map((c, col) => montarCelula('th', c, alins[col] || 'esq')))),
    h('tbody', trs));
  const qtd = trs.length;
  const rotulo = h('span', qtd > 1 ? `tabela · ${qtd} linhas` : 'tabela');
  const caixa = h('div.md-tabela-chat');
  const bt = botao('Copiar', {
    classe: 'fantasma pequeno',
    'data-acao': 'tabela-copiar',
    title: 'Copiar a tabela: cola em células na planilha e como tabela no documento',
  }, () => {
    void copiarTabela(tabela).then((ok) => {
      bt.textContent = ok ? 'Copiado' : 'Não copiou';
      setTimeout(() => { bt.textContent = 'Copiar'; }, 1500);
    });
  });
  caixa.append(h('div.md-tabela-cab', rotulo, bt), h('div.md-tabela-wrap', tabela));
  return caixa;
}

function paragrafo(linhas) {
  const p = h('p');
  linhas.forEach((nos, k) => {
    if (k > 0) p.append(h('br'));
    for (const no of nos) p.append(no);
  });
  return p;
}

/** Troca um <p> com tabela pelos blocos [p?, tabela, p?, tabela…]. Devolve quantas tabelas montou. */
function converterParagrafo(p) {
  const linhas = linhasDoParagrafo(p);
  if (linhas.length < 2) return 0;
  const blocos = [];
  let ini = 0;
  let qtd = 0;
  for (let achado = acharTabela(linhas, 0); achado; achado = acharTabela(linhas, ini)) {
    if (achado.i > ini) blocos.push(paragrafo(linhas.slice(ini, achado.i)));
    blocos.push(montarTabela(linhas, achado));
    qtd++;
    ini = achado.fim;
  }
  if (!qtd) return 0;
  if (ini < linhas.length) blocos.push(paragrafo(linhas.slice(ini)));
  p.after(...blocos);
  p.remove();
  return qtd;
}

/**
 * Monta as tabelas GFM dos <p> de cada `.prosa` em `raiz` (a própria `raiz` pode ser a `.prosa`).
 * Idempotente: o <p> lido sem tabela fica marcado; o convertido sai do DOM. Devolve quantas montou.
 */
export function tabelasNaProsa(raiz) {
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return 0;
  const prosas = [...raiz.querySelectorAll('.prosa')];
  if (raiz.classList && raiz.classList.contains('prosa')) prosas.unshift(raiz);
  let qtd = 0;
  for (const prosa of prosas) {
    for (const p of [...prosa.children]) {
      if (tagDe(p) !== 'P' || semTabela.has(p)) continue;
      const n = p.textContent.includes('|') && p.querySelector('br') ? converterParagrafo(p) : 0;
      if (n) qtd += n;
      else semTabela.add(p);
    }
  }
  return qtd;
}

// ---------------------------------------------------------------------------
// Cópia: texto puro no jeito do innerText (bloco quebra linha, célula vira tabulação)
// e HTML limpo, sem classe nem estilo. Caminho encurtado vai inteiro.
// ---------------------------------------------------------------------------

/** Fora da cópia: botão, ícone, mídia, o que está escondido e o decorativo (`aria-hidden`, como o número de linha do código). */
function pular(no) {
  if (PULAR_TAGS.has(tagDe(no))) return true;
  if (no.hidden === true) return true;
  if (typeof no.getAttribute === 'function' && (no.getAttribute('hidden') !== null || no.getAttribute('aria-hidden') === 'true')) return true;
  return temClasse(no, PULAR_CLASSES);
}

const caminhoDe = (no) => (typeof no.getAttribute === 'function' ? no.getAttribute('data-caminho-completo') : null);

/** Filhos que contam: de um <details> fechado, só o <summary> (o resto não aparece na tela). */
function filhosVisiveis(no) {
  const filhos = [...(no.childNodes || [])];
  if (tagDe(no) === 'DETAILS' && !no.open && !(typeof no.hasAttribute === 'function' && no.hasAttribute('open'))) {
    return filhos.filter((f) => tagDe(f) === 'SUMMARY');
  }
  return filhos;
}

const ehBloco = (no) => { const t = tagDe(no); return t === 'P' || t === 'TR' || t === 'TD' || t === 'TH' || BLOCO.has(t); };

/**
 * Passa pelos filhos com `visitar`. Dois elementos de linha vizinhos (o estado e o comando no
 * cartão de ferramenta, um selo e a hora) ganham `separar()` entre si: sem o CSS, o fragmento
 * copiado não diz que eles aparecem afastados, e o texto sairia grudado ("Concluídals -la").
 */
function visitarFilhos(no, visitar, separar) {
  let antInline = false;
  for (const f of filhosVisiveis(no)) {
    const copiado = f.nodeType === 1 && tagDe(f) !== 'BR' && !pular(f);
    const inline = copiado && !ehBloco(f);
    if (inline && antInline) separar();
    visitar(f);
    if (copiado || tagDe(f) === 'BR' || (f.nodeType === 3 && textoDe(f))) antInline = inline;
  }
}

function ehUltimoIrmao(no) {
  const pai = no.parentNode;
  const irmaos = !pai ? [] : pai.children ? [...pai.children] : [...(pai.childNodes || [])].filter((n) => n.nodeType === 1);
  return !irmaos.length || irmaos[irmaos.length - 1] === no;
}

/** Texto puro de um nó ou fragmento: <p> separa por linha em branco, bloco e linha de tabela por quebra, célula por tabulação. */
export function textoPlano(raiz) {
  const partes = [];
  const separar = () => {
    for (let k = partes.length - 1; k >= 0; k--) {
      const x = partes[k];
      if (typeof x === 'number') return;
      if (x) {
        if (!/\s$/.test(x)) partes.push(' ');
        return;
      }
    }
  };
  const andar = (no) => {
    if (no.nodeType === 3) {
      partes.push(textoDe(no));
      return;
    }
    if (no.nodeType !== 1 && no.nodeType !== 11) return;
    if (no.nodeType === 1 && pular(no)) return;
    const tag = tagDe(no);
    if (tag === 'BR') {
      partes.push('\n');
      return;
    }
    const cam = caminhoDe(no);
    if (cam) {
      partes.push(cam);
      return;
    }
    const quebra = tag === 'P' ? 2 : BLOCO.has(tag) || tag === 'TR' ? 1 : 0;
    if (quebra) partes.push(quebra);
    if (tag === 'TD' || tag === 'TH') {
      const ini = partes.length;
      visitarFilhos(no, andar, separar);
      // célula numa linha só: quebra e tabulação de dentro viram espaço
      const cel = partes.splice(ini).map((x) => (typeof x === 'number' ? ' ' : x)).join('').replace(/[\t\r\n]+/g, ' ');
      partes.push(cel);
      if (!ehUltimoIrmao(no)) partes.push('\t');
      return;
    }
    visitarFilhos(no, andar, separar);
    if (quebra) partes.push(quebra);
  };
  andar(raiz);
  // quebras exigidas seguidas valem a maior; nas pontas somem
  let out = '';
  let pendente = 0;
  for (const x of partes) {
    if (typeof x === 'number') {
      pendente = Math.max(pendente, x);
      continue;
    }
    if (!x) continue;
    if (pendente && out) out += '\n'.repeat(pendente);
    pendente = 0;
    out += x;
  }
  return out;
}

const escHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/** HTML limpo de um nó ou fragmento: só marcação de estrutura (parágrafo, lista, código, tabela, link http/https). */
export function htmlLimpo(raiz) {
  const filhosHtml = (no) => {
    const out = [];
    visitarFilhos(no, (f) => out.push(andar(f)), () => {
      const ult = out[out.length - 1];
      if (ult && !/\s$/.test(ult)) out.push(' ');
    });
    return out.join('');
  };
  const andar = (no) => {
    if (no.nodeType === 3) return escHtml(textoDe(no));
    if (no.nodeType === 11) return filhosHtml(no);
    if (no.nodeType !== 1 || pular(no)) return '';
    const tag = tagDe(no);
    if (tag === 'BR') return '<br>';
    if (tag === 'HR') return '<hr>';
    const cam = caminhoDe(no);
    if (cam) return tag === 'CODE' ? `<code>${escHtml(cam)}</code>` : escHtml(cam);
    const dentro = filhosHtml(no);
    if (!HTML_MANTER.has(tag)) return BLOCO.has(tag) ? `<div>${dentro}</div>` : dentro;
    const t = tag.toLowerCase();
    let attrs = '';
    if (t === 'a') {
      const href = no.getAttribute('href') || '';
      if (/^https?:\/\//i.test(href)) attrs = ` href="${escHtml(href)}"`;
    } else if (t === 'td' || t === 'th') {
      const al = ALIN_HTML[no.getAttribute('data-alin')];
      if (al) attrs = ` align="${al}"`;
    }
    return `<${t}${attrs}>${dentro}</${t}>`;
  };
  return andar(raiz);
}

const META = '<meta charset="utf-8">';

/** Texto (colunas por tabulação) e HTML de uma <table> montada aqui. */
export function copiaDaTabela(tabela) {
  return { texto: textoPlano(tabela), html: META + htmlLimpo(tabela) };
}

/** Texto e HTML de um trecho copiado (fragmento do Range); células soltas voltam para dentro de uma <table>. */
export function copiaDoFragmento(frag) {
  const topo = [...(frag.childNodes || [])].map(tagDe);
  let html = htmlLimpo(frag);
  if (topo.some((t) => t === 'TD' || t === 'TH')) html = `<table><tr>${html}</tr></table>`;
  else if (topo.some((t) => t === 'TR' || t === 'THEAD' || t === 'TBODY' || t === 'TFOOT')) html = `<table>${html}</table>`;
  return { texto: textoPlano(frag), html: META + html };
}

/** Põe texto e HTML na área de transferência pelo evento `copy` (síncrono, sem permissão). */
function copiarPorEvento(texto, html, alvo) {
  if (typeof document === 'undefined' || typeof document.execCommand !== 'function') return false;
  let ok = false;
  const ouvir = (e) => {
    if (!e.clipboardData) return;
    e.clipboardData.setData('text/plain', texto);
    e.clipboardData.setData('text/html', html);
    e.preventDefault();
    e.stopImmediatePropagation();
    ok = true;
  };
  const sel = typeof window !== 'undefined' && typeof window.getSelection === 'function' ? window.getSelection() : null;
  const antes = sel && sel.rangeCount ? sel.getRangeAt(0) : null;
  document.addEventListener('copy', ouvir, true);
  try {
    // o Safari só dispara `copy` com algo selecionado
    if (sel && alvo && typeof document.createRange === 'function') {
      const r = document.createRange();
      r.selectNodeContents(alvo);
      sel.removeAllRanges();
      sel.addRange(r);
    }
    document.execCommand('copy');
  } catch {
    ok = false;
  } finally {
    document.removeEventListener('copy', ouvir, true);
    if (sel && alvo) {
      sel.removeAllRanges();
      if (antes) sel.addRange(antes);
    }
  }
  return ok;
}

/** Copia a tabela nos dois formatos; sem a API nova, pelo evento `copy`; por último, só o texto. */
export async function copiarTabela(tabela) {
  const { texto, html } = copiaDaTabela(tabela);
  if (!texto) return false;
  const cb = typeof navigator !== 'undefined' ? navigator.clipboard : null;
  if (cb && typeof cb.write === 'function' && typeof ClipboardItem === 'function') {
    try {
      await cb.write([new ClipboardItem({
        'text/plain': new Blob([texto], { type: 'text/plain' }),
        'text/html': new Blob([html], { type: 'text/html' }),
      })]);
      return true;
    } catch {
      // cai no evento `copy` abaixo
    }
  }
  if (copiarPorEvento(texto, html, tabela)) return true;
  try {
    if (cb && typeof cb.writeText === 'function') {
      await cb.writeText(texto);
      return true;
    }
  } catch {
    // sem área de transferência
  }
  return false;
}
