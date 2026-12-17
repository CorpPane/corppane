// Revelação de caracteres ocultos (M-73, W-15 item 4, C-28).
// Faixas de contrato.md §10:
//   direção:      U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069
//   largura zero: U+200B–U+200D, U+2060, U+FEFF, U+E0000–U+E007F (tags)
//   controle:     U+0000–U+001F exceto \t (U+0009) e \n (U+000A), U+007F, U+0080–U+009F

export function tipoOculto(cp) {
  if (cp === 0x061c || cp === 0x200e || cp === 0x200f || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return 'direcao';
  if ((cp >= 0x200b && cp <= 0x200d) || cp === 0x2060 || cp === 0xfeff || (cp >= 0xe0000 && cp <= 0xe007f)) return 'largura_zero';
  if ((cp <= 0x1f && cp !== 0x09 && cp !== 0x0a) || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f)) return 'controle';
  return null;
}

/** "U+XXXX" com 4 dígitos, ou 5+ dígitos acima de 0xFFFF. */
export function marcador(cp) {
  return 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
}

/**
 * Divide o texto em segmentos: { t: "texto normal" } e { u: "U+202E", tipo }.
 * Percorre por ponto de código (pares substitutos inclusos), então U+E0001
 * vira um único marcador "U+E0001".
 */
export function segmentar(texto) {
  const segs = [];
  let buf = '';
  let total = 0;
  const s = texto === null || texto === undefined ? '' : String(texto);
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    const tipo = tipoOculto(cp);
    if (tipo) {
      if (buf) segs.push({ t: buf });
      buf = '';
      segs.push({ u: marcador(cp), tipo });
      total++;
    } else {
      buf += ch;
    }
  }
  if (buf) segs.push({ t: buf });
  return { segs, total };
}

/**
 * Texto de terminal (saída de comando, Leo): CRLF e o \r sozinho da barra de
 * progresso são quebra de linha, não caractere oculto. Os outros controles seguem revelados.
 */
export function textoDeTerminal(texto) {
  return texto === null || texto === undefined
    ? ''
    : String(texto).replace(/\r\n?/g, '\n').replace(/(^|\n)\uFEFF/g, '$1');
}

export function contarOcultos(texto) {
  return segmentar(texto).total;
}

/**
 * Monta nós DOM para o texto revelado. Devolve { no, total }.
 * Cada marcador é um <span class="u-oculto"> com título explicativo.
 */
export function revelarEm(el, texto) {
  const { segs, total } = segmentar(texto);
  for (const s of segs) {
    if (s.t !== undefined) el.append(document.createTextNode(s.t));
    else {
      const m = document.createElement('span');
      m.className = 'u-oculto';
      m.setAttribute('title', ROTULO_TIPO[s.tipo]);
      m.textContent = s.u;
      el.append(m);
    }
  }
  return total;
}

export const ROTULO_TIPO = {
  direcao: 'caractere de direção de texto',
  largura_zero: 'caractere de largura zero',
  controle: 'caractere de controle',
};

/** Resolve um ponteiro JSON (RFC 6901) dentro de `dados`. */
export function lerPonteiro(dados, ponteiro) {
  if (typeof ponteiro !== 'string') return undefined;
  if (ponteiro === '') return dados;
  if (!ponteiro.startsWith('/')) return undefined;
  let atual = dados;
  for (const bruto of ponteiro.slice(1).split('/')) {
    const k = bruto.replace(/~1/g, '/').replace(/~0/g, '~');
    if (atual === null || typeof atual !== 'object') return undefined;
    atual = atual[k];
  }
  return atual;
}
