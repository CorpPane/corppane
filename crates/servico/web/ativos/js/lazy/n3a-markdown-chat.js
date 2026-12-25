// Markdown completo na resposta do agente (#105544), sem 1 byte no pacote inicial.
//
// O formatar.js (Faixa 1, sem folga no orçamento C-33) só entende parágrafo, lista rasa, título
// virando negrito, bloco cercado e `código`, **negrito** e link num nível só: `**a `b`**` mostrava as
// crases, `---` e `> citação` ficavam crus, sublista perdia o recuo e um bloco de código no meio de
// uma lista numerada recomeçava a contagem em 1. Com o N3-A ligado, este módulo remonta cada prosa
// a partir do texto cru (`it.texto`), embrulhando o `atualizarItem` da Conversa (o mesmo jeito do
// `enviar` e do `fechar` em n3a-conversa.js): títulos h1–h6, citação e alertas do GitHub
// (`> [!NOTE]`), linha horizontal, listas aninhadas e soltas sem perder a numeração (código,
// citação e sublista dentro do item, número inicial, caixas de tarefa), código cercado ou recuado,
// tabela GFM (a mesma caixa de n3a-tabela-chat.js), itálico, negrito e riscado aninhados com código
// e link dentro, escapes, `<br>`, entidades comuns e autolink entre `<` e `>`.
//
// Mesmo vocabulário do formatar.js no que ele já fazia (p com <br> em cada quebra de linha, ul/ol/li,
// .codigo-bloco do próprio formatar.js, code, strong, a[target=_blank]): os pós-processadores do
// rodar() (caminhos, realce, máscara), a cópia e o narrador seguem iguais. Link que não é http(s)
// fica como texto `[rótulo](destino)`: é o processarLinksArquivosNaProsa que o vira chip de arquivo
// (ou prévia, se for imagem da área).
//
// CSP C-8 / Trusted Types: só createElement/createTextNode/textContent/setAttribute; nenhum HTML do
// texto é interpretado (só `<br>` vira quebra), nenhum estilo inline e nenhuma imagem externa
// carregada (CT-3): imagem http(s) vira link.

import { blocoCodigo, urlSegura } from '../formatar.js';
import { caixaTabela } from './n3a-tabela-chat.js';

/** Aninhamento máximo (citação, lista, ênfase): passou disso, vira texto. */
export const MAX_PROF_MD_CHAT = 24;
/** Prosa maior que isso fica com a montagem do formatar.js. */
export const MAX_CHARS_MD_CHAT = 1000000;

const RE_CERCA = /^ {0,3}(`{3,}|~{3,})(.*)$/;
const RE_TITULO = /^ {0,3}(#{1,6})(?:[ \t]+(.*))?$/;
const RE_HR = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
const RE_CITACAO = /^ {0,3}>[ \t]?(.*)$/;
const RE_ITEM = /^([ \t]*)([-*+]|(\d{1,9})[.)])([ \t]+)(.*)$/;
const RE_TAREFA = /^\[([ xX])\](?:[ \t]+(.*))?$/;
const RE_SETEXT_H1 = /^ {0,3}=+[ \t]*$/;
const RE_SEP_TABELA = /^[ \t]*\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$/;
const RE_ALERTA = /^[ \t]*\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\][ \t]*$/i;

const ALERTAS = {
  note: ['nota', 'Nota'],
  tip: ['dica', 'Dica'],
  important: ['importante', 'Importante'],
  warning: ['atencao', 'Atenção'],
  caution: ['cuidado', 'Cuidado'],
};

// Inline (todas com `y`: casam só na posição pedida, sem fatiar o texto)
const DESTINO = '((?:[^()\\s]|\\([^()\\s]{0,200}\\)){1,2048})(?:[ \\t]+"[^"\\n]{0,200}")?\\)';
const RE_LINK = new RegExp(`\\[([^\\]\\n]{1,500})\\]\\(${DESTINO}`, 'y');
const RE_IMG = new RegExp(`!\\[([^\\]\\n]{0,500})\\]\\(${DESTINO}`, 'y');
const RE_AUTOLINK = /<(https?:\/\/[^\s<>]{1,2048})>/iy;
const RE_URL = /https?:\/\/[^\s<>"'`]{1,2048}/iy;
const RE_BR = /<br[ \t]*\/?>/iy;
const RE_ENTIDADE = /&(amp|lt|gt|quot|apos|nbsp|#39|#x27|mdash|ndash|hellip|rarr|larr|copy|reg|trade|deg|times);/y;
const ENTIDADES = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#39': "'", '#x27': "'",
  mdash: '—', ndash: '–', hellip: '…', rarr: '→', larr: '←', copy: '©', reg: '®', trade: '™', deg: '°', times: '×',
};
const RE_PONTUACAO_ASCII = /[!-/:-@[-`{-~]/;
const RE_PONTUACAO = /[\p{P}\p{S}]/u;
const RE_ESPACO = /\s/u;
const RE_LETRA_DIGITO = /[\p{L}\p{N}]/u;

// ---------------------------------------------------------------------------
// Linhas: recuo em colunas (tab vai até a próxima parada de 4)
// ---------------------------------------------------------------------------

const vazia = (l) => !l.trim();

function recuo(l) {
  let col = 0;
  for (let i = 0; i < l.length; i++) {
    if (l[i] === ' ') col++;
    else if (l[i] === '\t') col += 4 - (col % 4);
    else break;
  }
  return col;
}

/** Tira até `n` colunas de recuo; o tab que passa do corte vira espaços. */
function tirarRecuo(l, n) {
  let col = 0;
  let i = 0;
  while (i < l.length && col < n) {
    if (l[i] === ' ') {
      col++;
      i++;
    } else if (l[i] === '\t') {
      const w = 4 - (col % 4);
      if (col + w > n) return ' '.repeat(col + w - n) + l.slice(i + 1);
      col += w;
      i++;
    } else {
      break;
    }
  }
  return l.slice(i);
}

function abreCerca(l) {
  const m = RE_CERCA.exec(l);
  if (!m || (m[1][0] === '`' && m[2].includes('`'))) return null;
  return { ch: m[1][0], n: m[1].length, ind: recuo(l), lang: (m[2].trim().split(/\s+/)[0] || '').slice(0, 40) };
}

/** Fecho da cerca em qualquer recuo, como no formatar.js (o agente desalinha o fecho dentro de lista). */
function fechaCerca(l, cerca) {
  const t = l.trim();
  if (t.length < cerca.n) return false;
  for (let k = 0; k < t.length; k++) if (t[k] !== cerca.ch) return false;
  return true;
}

function itemLista(l) {
  const m = RE_ITEM.exec(l);
  if (!m) return null;
  const ind = recuo(m[1]);
  const marca = m[2].length;
  let esp = 0;
  let col = ind + marca;
  for (const ch of m[4]) {
    const w = ch === '\t' ? 4 - (col % 4) : 1;
    esp += w;
    col += w;
  }
  let conteudo = m[5];
  let offset = ind + marca + esp;
  if (!conteudo.trim()) offset = ind + marca + 1;
  else if (esp > 4) {
    // 5+ espaços depois da marca: o item começa com código recuado (CommonMark)
    offset = ind + marca + 1;
    conteudo = ' '.repeat(esp - 1) + conteudo;
  }
  return { ind, ord: m[3] !== undefined, num: m[3] !== undefined ? Number(m[3]) : 1, offset, conteudo };
}

/** Linha que começa outro bloco (corta parágrafo e continuação preguiçosa). */
function comecaBloco(linhas, i) {
  const l = linhas[i];
  if (vazia(l) || recuo(l) >= 4) return false;
  return !!(abreCerca(l) || RE_TITULO.test(l) || RE_HR.test(l) || RE_CITACAO.test(l) || RE_ITEM.test(l) || inicioTabela(linhas, i));
}

/** Linha de texto que a linha seguinte sem recuo ainda continua (não é código, título nem linha horizontal). */
function aceitaPreguica(l) {
  return !vazia(l) && !abreCerca(l) && !RE_TITULO.test(l) && !RE_HR.test(l);
}

// ---------------------------------------------------------------------------
// Tabela GFM: células cortadas nas barras fora de `código`; `\|` é barra literal
// ---------------------------------------------------------------------------

/**
 * Índice das sequências de crase de `s`: `achar(de, n)` devolve onde começa a próxima sequência de
 * exatamente `n` crases a partir de `de` (ou -1). Os ponteiros só andam para a frente (O(total)).
 */
function indiceCrases(s) {
  const porTam = new Map();
  for (let k = s.indexOf('`'); k >= 0 && k < s.length; k = s.indexOf('`', k)) {
    let r = k;
    while (r < s.length && s[r] === '`') r++;
    const n = r - k;
    if (!porTam.has(n)) porTam.set(n, { pos: [], p: 0 });
    porTam.get(n).pos.push(k);
    k = r;
  }
  return (de, n) => {
    const e = porTam.get(n);
    if (!e) return -1;
    while (e.p < e.pos.length && e.pos[e.p] < de) e.p++;
    return e.p < e.pos.length ? e.pos[e.p] : -1;
  };
}

function celulasTabela(linha) {
  let s = linha.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|') && !s.endsWith('\\|')) s = s.slice(0, -1);
  const achar = indiceCrases(s);
  const cels = [];
  let atual = '';
  for (let k = 0; k < s.length; k++) {
    const ch = s[k];
    if (ch === '\\' && s[k + 1] === '|') {
      atual += '|';
      k++;
    } else if (ch === '`') {
      let r = k;
      while (r < s.length && s[r] === '`') r++;
      const fim = achar(r, r - k);
      if (fim >= 0) {
        // `\|` dentro do código também é barra (a tabela tira o escape antes do inline)
        atual += s.slice(k, fim + (r - k)).split('\\|').join('|');
        k = fim + (r - k) - 1;
      } else {
        atual += s.slice(k, r);
        k = r - 1;
      }
    } else if (ch === '|') {
      cels.push(atual.trim());
      atual = '';
    } else {
      atual += ch;
    }
  }
  cels.push(atual.trim());
  return cels;
}

function alinhamento(cel) {
  const t = cel.trim();
  if (t.startsWith(':') && t.endsWith(':') && t.length > 1) return 'centro';
  if (t.endsWith(':')) return 'dir';
  return 'esq';
}

/** Cabeçalho + separador com o mesmo número de colunas: `{ cab, alins }` ou null. */
function inicioTabela(linhas, i) {
  const l = linhas[i];
  const sep = linhas[i + 1];
  if (sep === undefined || !l.includes('|') || !sep.includes('|') || !RE_SEP_TABELA.test(sep)) return null;
  const cab = celulasTabela(l);
  const seps = celulasTabela(sep);
  if (cab.length !== seps.length) return null;
  return { cab, alins: seps.map(alinhamento) };
}

// ---------------------------------------------------------------------------
// Blocos: texto → [{t:'p'|'h'|'hr'|'cod'|'cit'|'lista'|'tab', …}]
// ---------------------------------------------------------------------------

/** Itens de uma lista a partir de `i`; devolve a linha onde ela acabou. */
function lerLista(linhas, i, out, prof) {
  const n = linhas.length;
  const m0 = itemLista(linhas[i]);
  const lista = { t: 'lista', ord: m0.ord, ini: m0.num, itens: [] };
  while (i < n) {
    const m = itemLista(linhas[i]);
    if (!m || m.ord !== lista.ord || recuo(linhas[i]) >= 4 || RE_HR.test(linhas[i])) break;
    let tarefa = null;
    let primeira = m.conteudo;
    const mt = RE_TAREFA.exec(primeira);
    if (mt) {
      tarefa = mt[1] !== ' ';
      primeira = mt[2] || '';
    }
    const conteudo = [primeira];
    let cerca = abreCerca(primeira);
    let preguica = !cerca && aceitaPreguica(primeira);
    let j = i + 1;
    while (j < n) {
      const s = linhas[j];
      if (cerca) {
        // dentro do código do item vale tudo até o fecho, com qualquer recuo
        const t = tirarRecuo(s, Math.min(recuo(s), m.offset));
        conteudo.push(t);
        j++;
        if (fechaCerca(t, cerca)) cerca = null;
        preguica = false;
        continue;
      }
      if (vazia(s)) {
        conteudo.push('');
        preguica = false;
        j++;
        continue;
      }
      const r = recuo(s);
      if (r > m.ind) {
        // filho do item: sublista, continuação, código; o agente recua 2 onde o item pede 3
        const t = tirarRecuo(s, Math.min(r, m.offset));
        conteudo.push(t);
        cerca = abreCerca(t);
        preguica = !cerca && aceitaPreguica(t);
        j++;
        continue;
      }
      // continuação preguiçosa: linha de texto sem recuo logo depois do texto do item
      if (preguica && !comecaBloco(linhas, j)) {
        conteudo.push(s.replace(/^[ \t]+/, ''));
        j++;
        continue;
      }
      break;
    }
    while (conteudo.length > 1 && vazia(conteudo[conteudo.length - 1])) conteudo.pop();
    lista.itens.push({ tarefa, blocos: lerBlocos(conteudo, prof + 1) });
    i = j;
  }
  out.push(lista);
  return i;
}

/** Linhas → blocos. `prof` conta citação e lista; no teto, o resto vira parágrafo cru. */
function lerBlocos(linhas, prof) {
  const out = [];
  const n = linhas.length;
  if (prof >= MAX_PROF_MD_CHAT) {
    const txt = linhas.filter((l) => !vazia(l)).map((l) => l.trim()).join('\n');
    if (txt) out.push({ t: 'p', txt });
    return out;
  }
  let i = 0;
  while (i < n) {
    const l = linhas[i];
    if (vazia(l)) {
      i++;
      continue;
    }
    const ind = recuo(l);

    // código recuado (4+ colunas, fora de parágrafo)
    if (ind >= 4) {
      const corpo = [];
      while (i < n && (vazia(linhas[i]) || recuo(linhas[i]) >= 4)) {
        corpo.push(tirarRecuo(linhas[i], 4));
        i++;
      }
      while (corpo.length && vazia(corpo[corpo.length - 1])) corpo.pop();
      out.push({ t: 'cod', lang: '', txt: corpo.join('\n'), aberto: false });
      continue;
    }

    // código cercado (aberto até o fim enquanto chega em pedaços)
    const cerca = abreCerca(l);
    if (cerca) {
      const corpo = [];
      let fechou = false;
      i++;
      while (i < n) {
        if (fechaCerca(linhas[i], cerca)) {
          fechou = true;
          i++;
          break;
        }
        corpo.push(tirarRecuo(linhas[i], cerca.ind));
        i++;
      }
      out.push({ t: 'cod', lang: cerca.lang, txt: corpo.join('\n'), aberto: !fechou });
      continue;
    }

    const mt = RE_TITULO.exec(l);
    if (mt) {
      out.push({ t: 'h', n: mt[1].length, txt: limparTitulo(mt[2] || '') });
      i++;
      continue;
    }

    if (RE_HR.test(l)) {
      out.push({ t: 'hr' });
      i++;
      continue;
    }

    if (RE_CITACAO.test(l)) {
      const interno = [];
      let cercaCit = null;
      let preguica = false;
      while (i < n) {
        const mc = RE_CITACAO.exec(linhas[i]);
        if (mc) {
          const t = mc[1];
          interno.push(t);
          if (cercaCit) {
            if (fechaCerca(t, cercaCit)) cercaCit = null;
            preguica = false;
          } else {
            cercaCit = abreCerca(t);
            preguica = !cercaCit && aceitaPreguica(t);
          }
          i++;
        } else if (preguica && !vazia(linhas[i]) && !comecaBloco(linhas, i)) {
          interno.push(linhas[i].replace(/^[ \t]+/, '')); // continuação preguiçosa
          i++;
        } else {
          break;
        }
      }
      const ma = RE_ALERTA.exec(interno[0]);
      const alerta = ma ? ALERTAS[ma[1].toLowerCase()] : null;
      out.push({ t: 'cit', alerta, blocos: lerBlocos(alerta ? interno.slice(1) : interno, prof + 1) });
      continue;
    }

    if (RE_ITEM.test(l)) {
      i = lerLista(linhas, i, out, prof);
      continue;
    }

    const tab = inicioTabela(linhas, i);
    if (tab) {
      i += 2;
      const corpo = [];
      while (i < n && !vazia(linhas[i]) && linhas[i].includes('|') && !abreCerca(linhas[i])) {
        corpo.push(celulasTabela(linhas[i]));
        i++;
      }
      out.push({ t: 'tab', cab: tab.cab, alins: tab.alins, corpo });
      continue;
    }

    // parágrafo: cada quebra de linha vira <br>, como no formatar.js
    const par = [l.trim()];
    i++;
    let titulo = false;
    while (i < n && !vazia(linhas[i])) {
      if (par.length === 1 && RE_SETEXT_H1.test(linhas[i])) {
        titulo = true;
        i++;
        break;
      }
      if (comecaBloco(linhas, i)) break;
      par.push(linhas[i].trim());
      i++;
    }
    out.push(titulo ? { t: 'h', n: 1, txt: par[0] } : { t: 'p', txt: par.join('\n') });
  }
  return out;
}

/** Título ATX sem a sequência de `#` do fim (só quando separada por espaço), em O(N). */
function limparTitulo(bruto) {
  let fim = bruto.length;
  while (fim > 0 && (bruto[fim - 1] === ' ' || bruto[fim - 1] === '\t')) fim--;
  let p = fim;
  while (p > 0 && bruto[p - 1] === '#') p--;
  if (p < fim && (p === 0 || bruto[p - 1] === ' ' || bruto[p - 1] === '\t')) {
    fim = p;
    while (fim > 0 && (bruto[fim - 1] === ' ' || bruto[fim - 1] === '\t')) fim--;
  }
  return bruto.slice(0, fim).trim();
}

// ---------------------------------------------------------------------------
// Inline: texto → lista ligada de nós; ênfase pelo algoritmo de delimitadores do CommonMark
// ---------------------------------------------------------------------------

/** Caractere (ponto de código inteiro) antes de `i` e a partir de `i`; borda conta como espaço. */
function charAntes(s, i) {
  if (i <= 0) return '\n';
  const c = s.charCodeAt(i - 1);
  return c >= 0xdc00 && c <= 0xdfff && i >= 2 ? s.slice(i - 2, i) : s[i - 1];
}
function charEm(s, i) {
  if (i >= s.length) return '\n';
  const c = s.codePointAt(i);
  return String.fromCodePoint(c);
}

function aparaUrl(u) {
  let fim = u.length;
  const contar = (t, ch) => t.split(ch).length - 1;
  while (fim > 0) {
    const c = u[fim - 1];
    if ('.,;:!?*_~'.includes(c)) {
      fim--;
      continue;
    }
    if (c === ')' || c === ']') {
      const t = u.slice(0, fim);
      if (contar(t, c) > contar(t, c === ')' ? '(' : '[')) {
        fim--;
        continue;
      }
    }
    break;
  }
  return u.slice(0, fim);
}

/**
 * Texto de uma linha/parágrafo → nós: {t:'txt',v} {t:'code',v} {t:'br'} {t:'a',href,filhos}
 * {t:'img',href,alt} e delimitadores {t:'d',ch,n,orig,abre,fecha}. Com `semLink` (rótulo de link),
 * nada vira link dentro.
 */
function tokens(s, prof, semLink) {
  const nos = [];
  let buf = '';
  const flush = () => {
    if (buf) nos.push({ t: 'txt', v: buf });
    buf = '';
  };
  const n = s.length;
  const achar = s.includes('`') ? indiceCrases(s) : null;
  let i = 0;
  while (i < n) {
    const c = s[i];
    if (c === '\\') {
      const d = s[i + 1];
      if (d === '\n') {
        flush();
        nos.push({ t: 'br' });
        i += 2;
        continue;
      }
      if (d && RE_PONTUACAO_ASCII.test(d)) {
        buf += d;
        i += 2;
        continue;
      }
      buf += c;
      i++;
      continue;
    }
    if (c === '\n') {
      flush();
      nos.push({ t: 'br' });
      i++;
      continue;
    }
    if (c === '`') {
      let r = i;
      while (r < n && s[r] === '`') r++;
      const run = r - i;
      const fim = achar ? achar(r, run) : -1;
      if (fim >= 0) {
        flush();
        let v = s.slice(r, fim).replace(/\n/g, ' ');
        if (v.length > 2 && v[0] === ' ' && v[v.length - 1] === ' ' && v.trim()) v = v.slice(1, -1);
        nos.push({ t: 'code', v });
        i = fim + run;
      } else {
        buf += s.slice(i, r);
        i = r;
      }
      continue;
    }
    if (c === '<') {
      RE_BR.lastIndex = i;
      const mb = RE_BR.exec(s);
      if (mb) {
        flush();
        nos.push({ t: 'br' });
        i += mb[0].length;
        continue;
      }
      if (!semLink) {
        RE_AUTOLINK.lastIndex = i;
        const ma = RE_AUTOLINK.exec(s);
        const href = ma ? urlSegura(ma[1]) : null;
        if (href) {
          flush();
          nos.push({ t: 'a', href, filhos: { t: 'txt', v: ma[1], prox: null } });
          i += ma[0].length;
          continue;
        }
      }
    }
    if (c === '&') {
      RE_ENTIDADE.lastIndex = i;
      const me = RE_ENTIDADE.exec(s);
      if (me) {
        buf += ENTIDADES[me[1]];
        i += me[0].length;
        continue;
      }
    }
    if (c === '!' && s[i + 1] === '[') {
      RE_IMG.lastIndex = i;
      const mi = RE_IMG.exec(s);
      if (mi) {
        const href = semLink ? null : urlSegura(mi[2]);
        if (href) {
          flush();
          nos.push({ t: 'img', href, alt: mi[1] });
        } else {
          buf += mi[0]; // caminho da área: o processarLinksArquivosNaProsa monta a prévia
        }
        i += mi[0].length;
        continue;
      }
    }
    if (c === '[') {
      RE_LINK.lastIndex = i;
      const ml = RE_LINK.exec(s);
      if (ml) {
        const href = semLink ? null : urlSegura(ml[2]);
        if (href) {
          flush();
          nos.push({ t: 'a', href, filhos: inline(ml[1], prof + 1, true) });
        } else {
          buf += ml[0]; // arquivo ou esquema recusado: o chip de arquivo lê o texto inteiro
        }
        i += ml[0].length;
        continue;
      }
    }
    if (!semLink && (c === 'h' || c === 'H') && !RE_LETRA_DIGITO.test(charAntes(s, i))) {
      RE_URL.lastIndex = i;
      const mu = RE_URL.exec(s);
      if (mu) {
        const url = aparaUrl(mu[0]);
        const href = urlSegura(url);
        if (href && url.length > 8) {
          flush();
          nos.push({ t: 'a', href, filhos: { t: 'txt', v: url, prox: null } });
          i += url.length;
          continue;
        }
      }
    }
    if (c === '*' || c === '_' || c === '~') {
      let r = i;
      while (r < n && s[r] === c) r++;
      const run = r - i;
      const antes = charAntes(s, i);
      const depois = charEm(s, r);
      const espA = RE_ESPACO.test(antes);
      const espD = RE_ESPACO.test(depois);
      const pontA = RE_PONTUACAO.test(antes);
      const pontD = RE_PONTUACAO.test(depois);
      const esq = !espD && (!pontD || espA || pontA);
      const dir = !espA && (!pontA || espD || pontD);
      // `_` no meio da palavra não abre nem fecha (nome_de_arquivo); `~` só em par (`~5 min` fica)
      const abre = c === '_' ? esq && (!dir || pontA) : esq;
      const fecha = c === '_' ? dir && (!esq || pontD) : dir;
      const valido = c === '~' ? run === 2 : run <= 3;
      flush();
      if (valido && (abre || fecha)) nos.push({ t: 'd', ch: c, n: run, orig: run, abre, fecha });
      else nos.push({ t: 'txt', v: s.slice(i, r) });
      i = r;
      continue;
    }
    buf += c;
    i++;
  }
  flush();
  return nos;
}

/** Casa os delimitadores (CommonMark "process emphasis", com o piso por tipo) e devolve a cabeça da lista. */
function enfase(nos) {
  const raiz = { t: 'raiz', prox: null };
  let ant = raiz;
  let dAnt = null;
  for (const no of nos) {
    no.ant = ant;
    no.prox = null;
    ant.prox = no;
    ant = no;
    if (no.t === 'd') {
      no.dAnt = dAnt;
      no.dProx = null;
      if (dAnt) dAnt.dProx = no;
      dAnt = no;
    }
  }
  const tirarNo = (x) => {
    x.ant.prox = x.prox;
    if (x.prox) x.prox.ant = x.ant;
  };
  const tirarDelim = (x) => {
    if (x.dAnt) x.dAnt.dProx = x.dProx;
    if (x.dProx) x.dProx.dAnt = x.dAnt;
  };
  let primeiro = null;
  for (const no of nos) {
    if (no.t === 'd') {
      primeiro = no;
      break;
    }
  }
  const piso = new Map();
  let atual = primeiro;
  while (atual) {
    if (!atual.fecha) {
      atual = atual.dProx;
      continue;
    }
    const chave = `${atual.ch}${atual.abre ? 1 : 0}${atual.orig % 3}`;
    const limite = piso.has(chave) ? piso.get(chave) : null;
    let ab = atual.dAnt;
    let achou = false;
    while (ab && ab !== limite) {
      if (ab.ch === atual.ch && ab.abre) {
        if (atual.ch === '~') {
          achou = ab.n === 2 && atual.n === 2;
        } else {
          const regra3 = (ab.fecha || atual.abre) && (ab.orig + atual.orig) % 3 === 0 && !(ab.orig % 3 === 0 && atual.orig % 3 === 0);
          achou = !regra3;
        }
        if (achou) break;
      }
      ab = ab.dAnt;
    }
    if (!achou) {
      piso.set(chave, atual.dAnt);
      const prox = atual.dProx;
      if (!atual.abre) tirarDelim(atual);
      atual = prox;
      continue;
    }
    const usa = atual.ch === '~' ? 2 : atual.n >= 2 && ab.n >= 2 ? 2 : 1;
    const tipo = atual.ch === '~' ? 'del' : usa === 2 ? 'strong' : 'em';
    const ini = ab.prox;
    const fim = atual.ant;
    const cont = { t: tipo, filhos: ini === atual ? null : ini, ant: ab, prox: atual };
    if (ini !== atual) {
      ini.ant = null;
      fim.prox = null;
    }
    ab.prox = cont;
    atual.ant = cont;
    // os delimitadores do meio viram texto dentro do contêiner
    ab.dProx = atual;
    atual.dAnt = ab;
    ab.n -= usa;
    atual.n -= usa;
    if (ab.n === 0) {
      tirarNo(ab);
      tirarDelim(ab);
    }
    if (atual.n === 0) {
      const prox = atual.dProx;
      tirarNo(atual);
      tirarDelim(atual);
      atual = prox;
    }
  }
  return raiz.prox;
}

function inline(s, prof, semLink) {
  if (prof > MAX_PROF_MD_CHAT) return { t: 'txt', v: s, prox: null };
  return enfase(tokens(s, prof, semLink));
}

/** Põe texto no fim de `pai`, emendando no nó de texto anterior. */
function textoEm(pai, v) {
  if (!v) return;
  const ult = pai.lastChild;
  if (ult && ult.nodeType === 3) ult.data += v;
  else pai.append(document.createTextNode(v));
}

function linkExterno(href) {
  const a = document.createElement('a');
  a.setAttribute('href', href);
  a.setAttribute('target', '_blank');
  a.setAttribute('rel', 'noopener noreferrer');
  return a;
}

/** Lista ligada → DOM sem recursão (ênfase muito aninhada não estoura a pilha); no teto, achata. */
function emitirInline(pai, cabeca, prof = 0) {
  const pilha = [{ pai, no: cabeca, prof }];
  while (pilha.length) {
    const topo = pilha[pilha.length - 1];
    const x = topo.no;
    if (!x) {
      pilha.pop();
      continue;
    }
    topo.no = x.prox;
    if (x.t === 'txt') textoEm(topo.pai, x.v);
    else if (x.t === 'd') textoEm(topo.pai, x.ch.repeat(x.n));
    else if (x.t === 'br') topo.pai.append(document.createElement('br'));
    else if (x.t === 'code') {
      const code = document.createElement('code');
      code.textContent = x.v;
      topo.pai.append(code);
    } else if (x.t === 'a') {
      const a = linkExterno(x.href);
      topo.pai.append(a);
      pilha.push({ pai: a, no: x.filhos, prof: topo.prof + 1 });
    } else if (x.t === 'img') {
      // CT-3: imagem externa nunca carrega sozinha; vira link para abrir fora
      const a = linkExterno(x.href);
      a.className = 'md-img-ext';
      a.setAttribute('title', `Imagem externa (não carregada): ${x.href}`);
      a.textContent = x.alt.trim() || 'imagem';
      topo.pai.append(a);
    } else if (x.t === 'em' || x.t === 'strong' || x.t === 'del') {
      if (topo.prof >= MAX_PROF_MD_CHAT) {
        pilha.push({ pai: topo.pai, no: x.filhos, prof: topo.prof });
      } else {
        const el = document.createElement(x.t);
        topo.pai.append(el);
        pilha.push({ pai: el, no: x.filhos, prof: topo.prof + 1 });
      }
    }
  }
}

/** Nós inline de um trecho de markdown (para célula de tabela, título e testes). */
export function inlineMarkdownChat(alvo, texto) {
  emitirInline(alvo, inline(String(texto ?? ''), 0, false));
  return alvo;
}

// ---------------------------------------------------------------------------
// Blocos → DOM
// ---------------------------------------------------------------------------

function celula(txt) {
  const frag = document.createDocumentFragment();
  emitirInline(frag, inline(txt, 1, false));
  return [...frag.childNodes];
}

function emitirBlocos(pai, blocos) {
  for (const b of blocos) {
    if (b.t === 'p') {
      const p = document.createElement('p');
      emitirInline(p, inline(b.txt, 0, false));
      pai.append(p);
    } else if (b.t === 'h') {
      const el = document.createElement(`h${b.n}`);
      emitirInline(el, inline(b.txt, 0, false));
      pai.append(el);
    } else if (b.t === 'hr') {
      pai.append(document.createElement('hr'));
    } else if (b.t === 'cod') {
      const caixa = blocoCodigo(b.txt, b.lang);
      // ainda chegando: o realce espera fechar (também quando o bloco está dentro de um item)
      if (b.aberto) caixa.setAttribute('data-cerca-aberta', '1');
      pai.append(caixa);
    } else if (b.t === 'cit') {
      const bq = document.createElement('blockquote');
      if (b.alerta) {
        bq.className = 'md-alerta';
        bq.setAttribute('data-alerta', b.alerta[0]);
        const tit = document.createElement('p');
        tit.className = 'md-alerta-tit';
        tit.textContent = b.alerta[1];
        bq.append(tit);
      }
      emitirBlocos(bq, b.blocos);
      pai.append(bq);
    } else if (b.t === 'lista') {
      const lista = document.createElement(b.ord ? 'ol' : 'ul');
      if (b.ord && b.ini !== 1) lista.setAttribute('start', String(b.ini));
      if (b.itens.some((it) => it.tarefa !== null)) lista.className = 'md-tarefas';
      for (const it of b.itens) {
        const li = document.createElement('li');
        if (it.tarefa !== null) {
          li.className = 'md-tarefa';
          const cx = document.createElement('input');
          cx.setAttribute('type', 'checkbox');
          cx.setAttribute('disabled', '');
          cx.disabled = true;
          if (it.tarefa) cx.setAttribute('checked', '');
          cx.checked = it.tarefa;
          cx.setAttribute('aria-label', it.tarefa ? 'Feito' : 'A fazer');
          li.append(cx);
        }
        // o 1º parágrafo do item vai direto no <li>, como no formatar.js
        let resto = it.blocos;
        if (resto[0] && resto[0].t === 'p') {
          emitirInline(li, inline(resto[0].txt, 0, false));
          resto = resto.slice(1);
        }
        emitirBlocos(li, resto);
        lista.append(li);
      }
      pai.append(lista);
    } else if (b.t === 'tab') {
      const ncol = b.cab.length;
      const corpo = b.corpo.map((linha) => Array.from({ length: ncol }, (_, k) => celula(linha[k] || '')));
      pai.append(caixaTabela(b.cab.map((c) => celula(c)), corpo, b.alins));
    }
  }
}

/** Analisa o texto do agente em blocos (exportado para teste). */
export function blocosMarkdownChat(texto) {
  return lerBlocos(String(texto ?? '').replace(/\r\n?/g, '\n').split('\n'), 0);
}

/** Monta o markdown de `texto` dentro de `alvo` (troca o conteúdo), no lugar do formatar.js. */
export function renderizarMarkdownChat(alvo, texto) {
  const frag = document.createDocumentFragment();
  emitirBlocos(frag, blocosMarkdownChat(texto));
  alvo.replaceChildren(frag);
  return alvo;
}

/** Remonta uma prosa; texto grande demais ou erro deixam a montagem do formatar.js. */
export function montarProsaRica(el, texto) {
  const s = String(texto ?? '');
  if (!el || s.length > MAX_CHARS_MD_CHAT) return false;
  try {
    renderizarMarkdownChat(el, s);
    return true;
  } catch {
    return false;
  }
}

/**
 * Liga o markdown completo numa Conversa: toda prosa que o `atualizarItem` da Faixa 1 monta (ao vivo,
 * ao abrir e ao carregar anteriores) é remontada daqui na mesma volta, antes da pintura; as que já
 * estavam na tela são remontadas agora. Idempotente.
 */
export function ligarMarkdownChat(c) {
  if (!c || c.n3aMdLigado || typeof c.atualizarItem !== 'function') return false;
  c.n3aMdLigado = true;
  const base = c.atualizarItem.bind(c);
  c.atualizarItem = (it, ...resto) => {
    const r = base(it, ...resto);
    if (it && it.tipo === 'prosa' && it.elProsa) montarProsaRica(it.elProsa, it.texto);
    return r;
  };
  for (const it of Array.isArray(c.itens) ? c.itens : []) {
    if (it && it.tipo === 'prosa' && it.elProsa) montarProsaRica(it.elProsa, it.texto);
  }
  return true;
}
