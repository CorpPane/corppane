// Parser Markdown puro para DOM (PS-A8, PS-C4, CT-3, M-73).
// Usa exclusivamente createElement / createTextNode / textContent.
// Zero HTML cru no DOM, zero DOMParser, zero element.style, zero imagem externa automática.

import { h, botao } from '../dom.js';
import { revelarEm } from '../revelar.js';
import { api } from '../api.js';
import { bytesUtf8 } from '../util.js';
import { montarBlocoCodigo, realcarEmElemento } from './realce-codigo.js';

export const MAX_BYTES_MD = 2 * 1024 * 1024; // 2 MiB (PS-A8)
export const MAX_NOS_MD = 20000; // 20.000 nós DOM (PS-A8)
export const MAX_PROF_MD = 32; // aninhamento máximo (PS-A8)

const EXTS_IMAGEM = new Set(['png', 'jpg', 'jpeg', 'webp', 'gif', 'avif', 'bmp', 'ico', 'svg']);

/** Anexa `?v=<token>` (ou `&v=<token>`) para bust de cache em `<img>` quando o arquivo muda/recarrega. */
export function urlComVersao(url, versao) {
  const u = String(url || '');
  const v = versao === null || versao === undefined ? '' : String(versao).trim();
  if (!u || !v) return u;
  const sep = u.includes('?') ? '&' : '?';
  return `${u}${sep}v=${encodeURIComponent(v)}`;
}
const RE_FENCE = /^ {0,3}(`{3,}|~{3,})[ \t]*([^`\s]*)[ \t]*$/;
const RE_HEADING = /^ {0,3}(#{1,6})[ \t]+(.+)$/;
const RE_HR = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
const RE_QUOTE = /^ {0,3}> ?(.*)$/;
const RE_UL = /^([ \t]*)([-*+])[ \t]+(.*)$/;
const RE_OL = /^([ \t]*)(\d{1,9})[.)][ \t]+(.*)$/;
const RE_CHECK = /^\[([ xX])\][ \t]+(.*)$/;
const RE_SEP_TABELA = /^[ \t]*(?:\|[ \t]*)?:?-{3,}:?(?:[ \t]*\|[ \t]*:?-{3,}:?)*(?:[ \t]*\|)?[ \t]*$/;

/** Remove `#` finais opcionais de título ATX e espaços ASCII das bordas em O(N) linear. */
function limparTituloAtx(bruto) {
  let fim = bruto.length;
  while (fim > 0 && (bruto[fim - 1] === ' ' || bruto[fim - 1] === '\t')) fim--;
  let p = fim;
  while (p > 0 && bruto[p - 1] === '#') p--;
  if (p < fim && (p === 0 || bruto[p - 1] === ' ' || bruto[p - 1] === '\t')) {
    fim = p;
    while (fim > 0 && (bruto[fim - 1] === ' ' || bruto[fim - 1] === '\t')) fim--;
  }
  return bruto.slice(0, fim).replace(/^[ \t]+/, '');
}

/** Valida URL externa estritamente http(s):// sem controles, espaços ou aspas. */
export function urlHttpSegura(bruto) {
  if (typeof bruto !== 'string') return null;
  const s = bruto.trim();
  if (!/^https?:\/\//i.test(s)) return null;
  if (/[\s\u0000-\u001f\u007f"'<>`\\]/.test(s)) return null;
  try {
    const u = new URL(s);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    return u.href;
  } catch {
    return null;
  }
}

/**
 * Resolve caminho relativo de Markdown contra o caminho do arquivo atual dentro da área.
 * Recusa qualquer esquema de URI, caminho absoluto, barra invertida ou escape `..` acima da raiz.
 * Devolve `{ caminho, linha }` ou `null`.
 */
export function resolverCaminhoRelativo(caminhoBase, destinoBruto) {
  if (typeof destinoBruto !== 'string') return null;
  const s = destinoBruto.trim();
  if (!s || s.length > 1024) return null;
  if (/[\u0000-\u001f\u007f\\]/.test(s)) return null;
  if (/^[a-z][a-z0-9+.-]*:/i.test(s) || s.startsWith('//')) return null;

  let parteCaminho = s;
  let hash = '';
  const idxHash = parteCaminho.indexOf('#');
  if (idxHash >= 0) {
    hash = parteCaminho.slice(idxHash + 1);
    parteCaminho = parteCaminho.slice(0, idxHash);
  }
  const idxQ = parteCaminho.indexOf('?');
  if (idxQ >= 0) parteCaminho = parteCaminho.slice(0, idxQ);
  if (!parteCaminho) return null;

  let dec;
  try {
    dec = decodeURIComponent(parteCaminho);
  } catch {
    return null;
  }
  if (/[\u0000-\u001f\u007f\\]/.test(dec)) return null;

  const baseSegs = dec.startsWith('/')
    ? []
    : String(caminhoBase || '').split('/').filter(Boolean).slice(0, -1);
  const segs = [...baseSegs];
  for (const raw of dec.split('/')) {
    if (!raw || raw === '.') continue;
    if (raw === '..') {
      if (!segs.length) return null; // escape acima da raiz da área
      segs.pop();
    } else {
      segs.push(raw);
    }
  }
  if (!segs.length || segs.length > 64) return null;
  let linha = null;
  const ml = /^L(\d{1,7})(?:-L(\d{1,7}))?$/i.exec(hash);
  if (ml) linha = { inicio: Number(ml[1]), fim: ml[2] ? Number(ml[2]) : Number(ml[1]) };
  return { caminho: segs.join('/'), linha, ancora: hash && !ml ? hash : '' };
}

export function ehExtensaoImagem(caminho) {
  const m = /\.([a-z0-9]{1,8})$/i.exec(String(caminho || ''));
  return !!(m && EXTS_IMAGEM.has(m[1].toLowerCase()));
}

function slugTitulo(txt, indice) {
  const limpo = String(txt || '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return `md-h-${indice}${limpo ? '-' + limpo : ''}`;
}

function dividirLinhaTabela(linha) {
  let s = linha.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|')) s = s.slice(0, -1);
  const cels = [];
  let atual = '';
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '\\' && s[i + 1] === '|') {
      atual += '|';
      i++;
    } else if (s[i] === '|') {
      cels.push(atual.trim());
      atual = '';
    } else {
      atual += s[i];
    }
  }
  cels.push(atual.trim());
  return cels;
}

function alinhamentosTabela(linhaSep) {
  return dividirLinhaTabela(linhaSep).map((c) => {
    const t = c.trim();
    const esq = t.startsWith(':');
    const dir = t.endsWith(':');
    if (esq && dir) return 'centro';
    if (dir) return 'dir';
    return 'esq';
  });
}

function extrairFrontmatter(linhas) {
  if (!linhas.length || linhas[0].trim() !== '---') return { yaml: null, inicio: 0 };
  for (let i = 1; i < Math.min(linhas.length, 400); i++) {
    const t = linhas[i].trim();
    if (t === '---' || t === '...') {
      return { yaml: linhas.slice(1, i).join('\n'), inicio: i + 1 };
    }
  }
  return { yaml: null, inicio: 0 };
}

/**
 * Renderiza Markdown em uma árvore DOM segura sob todas as regras PS-A8/PS-C4/CT-3/M-73.
 * `opcoes`: { area, caminho, aoAbrirRelativo(caminho, linha), maxBytes, maxNos, maxProf }
 * Devolve `{ el, titulos, truncado, motivo, nos, ocultos }`.
 */
export function renderizarMarkdown(fonte, opcoes = {}) {
  const textoFonte = String(fonte ?? '');
  const maxBytes = Number.isInteger(opcoes.maxBytes) && opcoes.maxBytes > 0 ? opcoes.maxBytes : MAX_BYTES_MD;
  const maxNos = Number.isInteger(opcoes.maxNos) && opcoes.maxNos > 0 ? opcoes.maxNos : MAX_NOS_MD;
  const maxProf = Number.isInteger(opcoes.maxProf) && opcoes.maxProf > 0 ? opcoes.maxProf : MAX_PROF_MD;
  const area = typeof opcoes.area === 'string' ? opcoes.area : '';
  const caminhoBase = typeof opcoes.caminho === 'string' ? opcoes.caminho : '';
  const aoAbrirRelativo = typeof opcoes.aoAbrirRelativo === 'function' ? opcoes.aoAbrirRelativo : null;
  const versaoImagem = opcoes.versaoImagem ?? opcoes.versao ?? opcoes.etag ?? opcoes.mtime ?? '';
  const versoesImagens = opcoes.versoesImagens || null;

  const raiz = h('article.md-doc');
  const titulos = [];
  const estado = { nos: 1, truncado: false, motivo: null, ocultos: 0 };

  if (bytesUtf8(textoFonte) > maxBytes) {
    estado.truncado = true;
    estado.motivo = 'teto_bytes';
    raiz.append(
      h('div.faixa.vez',
        h('span.faixa-tit', 'Documento Markdown acima do limite de 2 MiB.'),
        h('span', 'Use o modo Código ou baixe o arquivo para inspecionar o conteúdo completo.'),
      ),
    );
    return { el: raiz, titulos, ...estado };
  }

  const podeCriar = (qtd = 1) => {
    if (estado.truncado) return false;
    if (estado.nos + qtd > maxNos) {
      estado.truncado = true;
      estado.motivo = 'teto_nos';
      return false;
    }
    estado.nos += qtd;
    return true;
  };

  const criarEl = (tag, classe) => {
    if (!podeCriar(1)) return null;
    const el = document.createElement(tag);
    if (classe) el.className = classe;
    return el;
  };

  const anexarTextoRevelado = (pai, txt) => {
    if (!txt || estado.truncado) return;
    if (!podeCriar(1)) return;
    const antes = pai.childNodes.length;
    const nOc = revelarEm(pai, txt);
    estado.ocultos += nOc;
    const criados = Math.max(0, pai.childNodes.length - antes - 1);
    if (criados > 0) {
      estado.nos += criados;
      if (estado.nos > maxNos) {
        estado.truncado = true;
        estado.motivo = 'teto_nos';
      }
    }
  };

  const emitirImagem = (pai, alt, destino) => {
    const extUrl = urlHttpSegura(destino);
    // CT-3 / PS-A8: imagem externa bloqueada por padrão — nunca cria <img src="https://...">
    if (extUrl || /^\/\//.test(destino.trim())) {
      const box = criarEl('span', 'md-img-bloqueada');
      if (!box) return;
      box.setAttribute('data-img-externa', 'bloqueada');
      anexarTextoRevelado(box, alt ? `Imagem externa bloqueada: ${alt}` : 'Imagem externa bloqueada');
      if (extUrl && podeCriar(2)) {
        box.append(document.createTextNode(' · '));
        const a = document.createElement('a');
        a.setAttribute('href', extUrl);
        a.setAttribute('target', '_blank');
        a.setAttribute('rel', 'noopener noreferrer');
        a.textContent = 'Abrir link externo ↗';
        box.append(a);
      }
      pai.append(box);
      return;
    }

    const rel = resolverCaminhoRelativo(caminhoBase, destino);
    if (rel && area && ehExtensaoImagem(rel.caminho)) {
      const fig = criarEl('figure', 'md-fig');
      if (!fig) return;
      const img = criarEl('img', 'md-img');
      if (!img) return;
      img.setAttribute('loading', 'lazy');
      img.setAttribute('alt', alt || rel.caminho.split('/').pop() || 'Imagem');
      const vArq = versoesImagens
        ? (versoesImagens instanceof Map ? versoesImagens.get(rel.caminho) : versoesImagens[rel.caminho])
        : '';
      img.setAttribute('src', urlComVersao(api.urlArquivoConteudo(area, rel.caminho), vArq || versaoImagem));
      fig.append(img);
      if (alt) {
        const cap = criarEl('figcaption', 'apoio');
        if (cap) {
          anexarTextoRevelado(cap, alt);
          fig.append(cap);
        }
      }
      pai.append(fig);
      return;
    }

    // Destino não-imagem ou esquema bloqueado → placeholder textual seguro
    const ph = criarEl('span', 'md-img-bloqueada');
    if (!ph) return;
    anexarTextoRevelado(ph, `[imagem: ${alt || destino}]`);
    pai.append(ph);
  };

  const emitirLink = (pai, rotulo, destino, prof) => {
    const s = String(destino || '').trim();
    const extUrl = urlHttpSegura(s);
    if (extUrl) {
      const a = criarEl('a', 'md-link-ext');
      if (!a) return;
      a.setAttribute('href', extUrl);
      a.setAttribute('target', '_blank');
      a.setAttribute('rel', 'noopener noreferrer');
      emitirInline(a, rotulo, prof + 1);
      pai.append(a);
      return;
    }
    if (s.startsWith('#') && s.length > 1) {
      const alvoSlug = s.slice(1).toLowerCase();
      const a = criarEl('a', 'md-link-interno');
      if (!a) return;
      a.setAttribute('href', `#${encodeURIComponent(alvoSlug)}`);
      a.addEventListener('click', (e) => {
        e.preventDefault();
        const ach = titulos.find((t) => t.id === alvoSlug || t.id.endsWith(`-${alvoSlug}`));
        if (ach && ach.el && typeof ach.el.scrollIntoView === 'function') ach.el.scrollIntoView({ behavior: 'smooth' });
      });
      emitirInline(a, rotulo, prof + 1);
      pai.append(a);
      return;
    }
    const rel = resolverCaminhoRelativo(caminhoBase, s);
    if (rel) {
      const a = criarEl('a', 'md-link-interno');
      if (!a) return;
      a.setAttribute('data-caminho-rel', rel.caminho);
      a.setAttribute('href', `/vps/arquivo?caminho=${encodeURIComponent(rel.caminho)}${rel.linha ? `#L${rel.linha.inicio}` : ''}`);
      a.addEventListener('click', (e) => {
        e.preventDefault();
        if (aoAbrirRelativo) aoAbrirRelativo(rel.caminho, rel.linha);
      });
      emitirInline(a, rotulo, prof + 1);
      pai.append(a);
      return;
    }
    // Esquema proibido ou escape acima da raiz: vira texto literal
    anexarTextoRevelado(pai, `[${rotulo}](${destino})`);
  };

  const emitirInline = (pai, s, prof = 0) => {
    if (!s || estado.truncado) return;
    if (prof >= maxProf) {
      anexarTextoRevelado(pai, s);
      return;
    }
    let i = 0;
    let buf = '';
    const flush = () => {
      if (buf) {
        anexarTextoRevelado(pai, buf);
        buf = '';
      }
    };

    while (i < s.length && !estado.truncado) {
      const c = s[i];
      if (c === '\\' && i + 1 < s.length && /[\\`*_{}[\]()#+\-.!|]/.test(s[i + 1])) {
        buf += s[i + 1];
        i += 2;
        continue;
      }
      if (c === '`') {
        const fim = s.indexOf('`', i + 1);
        if (fim > i) {
          flush();
          const code = criarEl('code');
          if (code) {
            anexarTextoRevelado(code, s.slice(i + 1, fim));
            pai.append(code);
          }
          i = fim + 1;
          continue;
        }
      }
      if (c === '!' && s[i + 1] === '[') {
        const m = /^!\[([^\]\n]{0,400})\]\(([^()\s]{1,2048})(?:\s+"[^"\n]{0,200}")?\)/.exec(s.slice(i));
        if (m) {
          flush();
          emitirImagem(pai, m[1], m[2]);
          i += m[0].length;
          continue;
        }
      }
      if (c === '[') {
        const m = /^\[([^\]\n]{1,500})\]\(([^()\s]{1,2048})(?:\s+"[^"\n]{0,200}")?\)/.exec(s.slice(i));
        if (m) {
          flush();
          emitirLink(pai, m[1], m[2], prof);
          i += m[0].length;
          continue;
        }
      }
      if ((c === '*' && s[i + 1] === '*') || (c === '_' && s[i + 1] === '_')) {
        const par = c + c;
        const fim = s.indexOf(par, i + 2);
        if (fim > i + 2) {
          flush();
          const strong = criarEl('strong');
          if (strong) {
            emitirInline(strong, s.slice(i + 2, fim), prof + 1);
            pai.append(strong);
          }
          i = fim + 2;
          continue;
        }
      }
      if (c === '~' && s[i + 1] === '~') {
        const fim = s.indexOf('~~', i + 2);
        if (fim > i + 2) {
          flush();
          const del = criarEl('del');
          if (del) {
            emitirInline(del, s.slice(i + 2, fim), prof + 1);
            pai.append(del);
          }
          i = fim + 2;
          continue;
        }
      }
      if ((c === '*' || c === '_') && s[i + 1] !== c && s[i + 1] !== ' ') {
        const fim = s.indexOf(c, i + 1);
        if (fim > i + 1 && s[fim - 1] !== ' ') {
          flush();
          const em = criarEl('em');
          if (em) {
            emitirInline(em, s.slice(i + 1, fim), prof + 1);
            pai.append(em);
          }
          i = fim + 1;
          continue;
        }
      }
      if ((c === 'h' || c === 'H') && /^https?:\/\//i.test(s.slice(i, i + 8))) {
        const m = /^https?:\/\/[^\s<>"'`]+/i.exec(s.slice(i));
        if (m) {
          const brutoUrl = m[0];
          let fimUrl = brutoUrl.length;
          while (fimUrl > 0 && '.,;:!?)]'.includes(brutoUrl[fimUrl - 1])) fimUrl--;
          const url = brutoUrl.slice(0, fimUrl);
          const href = urlHttpSegura(url);
          if (href) {
            flush();
            const a = criarEl('a', 'md-link-ext');
            if (a) {
              a.setAttribute('href', href);
              a.setAttribute('target', '_blank');
              a.setAttribute('rel', 'noopener noreferrer');
              anexarTextoRevelado(a, url);
              pai.append(a);
            }
            i += url.length;
            continue;
          }
        }
      }
      buf += c;
      i++;
    }
    flush();
  };

  const ehInicioBlocoEspecial = (linhas, i) => {
    const l = linhas[i];
    if (!l || !l.trim()) return true;
    if (RE_FENCE.test(l) || RE_HEADING.test(l) || RE_HR.test(l) || RE_QUOTE.test(l)) return true;
    if (RE_UL.test(l) || RE_OL.test(l)) return true;
    if (l.includes('|') && i + 1 < linhas.length && RE_SEP_TABELA.test(linhas[i + 1])) return true;
    return false;
  };

  const emitirBlocos = (pai, linhas, prof = 0) => {
    if (estado.truncado) return;
    if (prof >= maxProf) {
      const p = criarEl('p');
      if (p) {
        anexarTextoRevelado(p, linhas.join('\n'));
        pai.append(p);
      }
      return;
    }

    let i = 0;
    while (i < linhas.length && !estado.truncado) {
      const linha = linhas[i];
      if (!linha.trim()) {
        i++;
        continue;
      }

      // Bloco de código cercado + botão Copiar + M-73
      const mf = RE_FENCE.exec(linha);
      if (mf) {
        const cerca = mf[1];
        const lang = mf[2] || '';
        const corpo = [];
        i++;
        while (i < linhas.length) {
          const t = linhas[i].trim();
          if (t.startsWith(cerca[0].repeat(cerca.length)) && t.replace(/[`~]/g, '') === '') {
            i++;
            break;
          }
          corpo.push(linhas[i]);
          i++;
        }
        const codigoTexto = corpo.join('\n');
        const folgaNos = Math.max(0, maxNos - estado.nos - 24);
        if (folgaNos >= 12) {
          const rCod = montarBlocoCodigo(codigoTexto, {
            lang,
            classe: 'md-bloco-cod',
            classeCab: 'md-cod-cab',
            maxNos: folgaNos,
          });
          estado.ocultos += rCod.ocultos;
          estado.nos += rCod.nos;
          if (estado.nos > maxNos) {
            estado.truncado = true;
            estado.motivo = 'teto_nos';
          }
          pai.append(rCod.el);
          continue;
        }
        const box = criarEl('div', 'md-bloco-cod');
        if (!box) break;
        const cab = criarEl('div', 'md-cod-cab');
        const pre = criarEl('pre');
        const code = criarEl('code');
        if (!cab || !pre || !code) break;
        if (lang && podeCriar(1)) {
          const spLang = document.createElement('span');
          spLang.className = 'apoio mono';
          spLang.textContent = lang;
          cab.append(spLang);
        }
        if (podeCriar(3)) {
          const btCopiar = botao('Copiar', { classe: 'fantasma pequeno', icone: 'copiar', rotuloAria: 'Copiar bloco de código' }, async () => {
            try {
              if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                await navigator.clipboard.writeText(codigoTexto);
                btCopiar.textContent = 'Copiado';
                setTimeout(() => { btCopiar.textContent = 'Copiar'; }, 1500);
              }
            } catch { /* sem permissão */ }
          });
          cab.append(btCopiar);
        }
        anexarTextoRevelado(code, codigoTexto);
        pre.append(code);
        box.append(cab, pre);
        pai.append(box);
        continue;
      }

      // Título h1-h6
      const mh = RE_HEADING.exec(linha);
      if (mh) {
        const nivel = Math.min(6, mh[1].length);
        const textoTit = limparTituloAtx(mh[2]);
        const id = slugTitulo(textoTit, titulos.length + 1);
        const el = criarEl(`h${nivel}`, 'md-h');
        if (!el) break;
        el.id = id;
        emitirInline(el, textoTit, prof + 1);
        const textoLimpo = (el.textContent || textoTit).trim();
        titulos.push({ nivel, texto: textoLimpo, id, el });
        pai.append(el);
        i++;
        continue;
      }

      // Linha horizontal
      if (RE_HR.test(linha)) {
        const hr = criarEl('hr', 'md-hr');
        if (hr) pai.append(hr);
        i++;
        continue;
      }

      // Citação (suporta aninhamento até maxProf)
      if (RE_QUOTE.test(linha)) {
        const citLinhas = [];
        while (i < linhas.length && RE_QUOTE.test(linhas[i])) {
          citLinhas.push(RE_QUOTE.exec(linhas[i])[1]);
          i++;
        }
        const bq = criarEl('blockquote', 'md-cit');
        if (!bq) break;
        emitirBlocos(bq, citLinhas, prof + 1);
        pai.append(bq);
        continue;
      }

      // Tabela GFM rolável
      if (linha.includes('|') && i + 1 < linhas.length && RE_SEP_TABELA.test(linhas[i + 1])) {
        const cabCels = dividirLinhaTabela(linha);
        const alins = alinhamentosTabela(linhas[i + 1]);
        i += 2;
        const linhasDados = [];
        while (i < linhas.length && linhas[i].trim() && linhas[i].includes('|') && !RE_FENCE.test(linhas[i])) {
          linhasDados.push(dividirLinhaTabela(linhas[i]));
          i++;
        }
        const wrap = criarEl('div', 'md-tabela-wrap');
        const tab = criarEl('table', 'md-tabela');
        const thead = criarEl('thead');
        const trCab = criarEl('tr');
        if (!wrap || !tab || !thead || !trCab) break;
        if (cabCels.length >= 5) tab.setAttribute('data-cols-faixa', 'ampla');
        else if (cabCels.length === 4) tab.setAttribute('data-cols-faixa', 'media');
        else if (cabCels.length === 2) tab.setAttribute('data-cols-faixa', 'par');
        cabCels.forEach((c, idx) => {
          const th = criarEl('th');
          if (!th) return;
          th.setAttribute('data-alin', alins[idx] || 'esq');
          emitirInline(th, c, prof + 1);
          trCab.append(th);
        });
        thead.append(trCab);
        const tbody = criarEl('tbody');
        if (!tbody) break;
        for (const row of linhasDados) {
          if (estado.truncado) break;
          const tr = criarEl('tr');
          if (!tr) break;
          for (let col = 0; col < cabCels.length; col++) {
            const td = criarEl('td');
            if (!td) break;
            const brutoCel = row[col] || '';
            td.setAttribute('data-alin', alins[col] || 'esq');
            if (brutoCel.length > 0 && brutoCel.length <= 14 && !/\s/.test(brutoCel)) {
              td.setAttribute('data-curta', '1');
            }
            emitirInline(td, brutoCel, prof + 1);
            tr.append(td);
          }
          tbody.append(tr);
        }
        tab.append(thead, tbody);
        wrap.append(tab);
        pai.append(wrap);
        continue;
      }

      // Listas (ordenadas, não ordenadas, checklists e sub-listas por indentação)
      const mul = RE_UL.exec(linha);
      const mol = mul ? null : RE_OL.exec(linha);
      if (mul || mol) {
        const ordenada = !!mol;
        const indentBase = (mul ? mul[1] : mol[1]).replace(/\t/g, '  ').length;
        const lista = criarEl(ordenada ? 'ol' : 'ul', 'md-lista');
        if (!lista) break;
        while (i < linhas.length && !estado.truncado) {
          const mu = RE_UL.exec(linhas[i]);
          const mo = mu ? null : RE_OL.exec(linhas[i]);
          if (!mu && !mo) break;
          const ind = (mu ? mu[1] : mo[1]).replace(/\t/g, '  ').length;
          if (ind < indentBase) break;
          if (ind === indentBase && (!!mo !== ordenada)) break;
          const textoItem = mu ? mu[3] : mo[3];
          const li = criarEl('li');
          if (!li) break;
          const mchk = !ordenada ? RE_CHECK.exec(textoItem) : null;
          if (mchk) {
            li.className = 'md-check';
            const cb = criarEl('input');
            if (cb) {
              cb.setAttribute('type', 'checkbox');
              cb.type = 'checkbox';
              cb.disabled = true;
              cb.checked = mchk[1].toLowerCase() === 'x';
              cb.setAttribute('aria-label', cb.checked ? 'Concluído' : 'Pendente');
              li.append(cb);
            }
            const sp = criarEl('span');
            if (sp) {
              emitirInline(sp, mchk[2], prof + 1);
              li.append(sp);
            }
          } else {
            emitirInline(li, textoItem, prof + 1);
          }
          i++;
          // Coleta sub-itens mais indentados
          const subLinhas = [];
          while (i < linhas.length) {
            const prox = linhas[i];
            if (!prox.trim()) break;
            const pmu = RE_UL.exec(prox);
            const pmo = pmu ? null : RE_OL.exec(prox);
            const pInd = (pmu ? pmu[1] : pmo ? pmo[1] : prox.match(/^[ \t]*/)[0]).replace(/\t/g, '  ').length;
            if (pInd > indentBase) {
              subLinhas.push(prox);
              i++;
            } else {
              break;
            }
          }
          if (subLinhas.length) emitirBlocos(li, subLinhas, prof + 1);
          lista.append(li);
        }
        pai.append(lista);
        continue;
      }

      // Parágrafo
      const par = [];
      while (i < linhas.length && !ehInicioBlocoEspecial(linhas, i)) {
        par.push(linhas[i]);
        i++;
      }
      if (!par.length) {
        // Caso borda: linha com `|` sem separador ou similar
        par.push(linhas[i]);
        i++;
      }
      const p = criarEl('p');
      if (!p) break;
      let bufPar = '';
      par.forEach((l, idx) => {
        if (idx === 0) {
          bufPar = l;
          return;
        }
        const ant = par[idx - 1];
        if (ant.endsWith('  ') || ant.endsWith('\\')) {
          let limpo = bufPar;
          if (limpo.endsWith('\\')) {
            limpo = limpo.slice(0, -1);
          } else {
            let fimEsp = limpo.length;
            while (fimEsp > 0 && limpo[fimEsp - 1] === ' ') fimEsp--;
            limpo = limpo.slice(0, fimEsp);
          }
          emitirInline(p, limpo, prof + 1);
          if (podeCriar(1)) p.append(document.createElement('br'));
          bufPar = l.replace(/^[ \t]+/, '');
        } else {
          bufPar += ` ${l.trim()}`;
        }
      });
      if (bufPar) emitirInline(p, bufPar, prof + 1);
      pai.append(p);
    }
  };

  const linhas = textoFonte.replace(/\r\n?/g, '\n').split('\n');
  const { yaml, inicio } = extrairFrontmatter(linhas);
  if (yaml !== null && podeCriar(4)) {
    const det = document.createElement('details');
    det.className = 'md-frontmatter';
    const sum = document.createElement('summary');
    sum.textContent = 'Metadados (frontmatter YAML)';
    const pre = document.createElement('pre');
    pre.className = 'md-yaml';
    const rYaml = realcarEmElemento(pre, yaml, { dica: 'yaml', maxNos: Math.max(0, maxNos - estado.nos - 50) });
    estado.ocultos += rYaml.ocultos;
    estado.nos += rYaml.nos;
    det.append(sum, pre);
    raiz.append(det);
  }

  emitirBlocos(raiz, linhas.slice(inicio), 0);

  if (estado.truncado) {
    raiz.append(
      h('div.faixa.vez',
        h('span.faixa-tit', 'Prévia resumida pelo limite de segurança.'),
        h('span', `Exibição interrompida em ${maxNos} nós DOM (PS-A8). Use Código para ver o texto integral.`),
      ),
    );
  }

  return { el: raiz, titulos, ...estado };
}
