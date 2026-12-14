// Leo: texto visível ao usuário não cita etapa interna do projeto ("Onda 2", "Onda 3"...).
// Lê toda string e template literal dos módulos da tela (comentários não contam: são do código,
// e o exportador de publicação já trata) e o texto do index.html fora de comentários.
// Rodar: node scripts/a fila de testes.mjs --prioridade rapido -- node --test portal-testes/sem-etapa-interna.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const PROIBIDO = /\bOnda \d/;

function arquivos(dir, ext) {
  const out = [];
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) out.push(...arquivos(p, ext));
    else if (p.endsWith(ext)) out.push(p);
  }
  return out;
}

/** Strings e templates de um fonte JS, com a linha de cada um (comentários e código ficam de fora). */
export function literais(fonte) {
  const res = [];
  let i = 0;
  let linha = 1;
  const n = fonte.length;
  const avancar = (c) => { if (c === '\n') linha++; };
  while (i < n) {
    const c = fonte[i];
    const d = fonte[i + 1];
    if (c === '/' && d === '/') {
      while (i < n && fonte[i] !== '\n') i++;
      continue;
    }
    if (c === '/' && d === '*') {
      i += 2;
      while (i < n && !(fonte[i] === '*' && fonte[i + 1] === '/')) avancar(fonte[i++]);
      i += 2;
      continue;
    }
    if (c === '\'' || c === '"' || c === '`') {
      const ini = linha;
      let s = '';
      i++;
      let prof = 0; // profundidade de ${ } dentro do template
      while (i < n) {
        const x = fonte[i];
        if (x === '\\') { s += fonte[i + 1] || ''; avancar(fonte[i + 1]); i += 2; continue; }
        if (c === '`' && x === '$' && fonte[i + 1] === '{') { prof++; s += ' '; i += 2; continue; }
        if (c === '`' && prof > 0) {
          if (x === '{') prof++;
          else if (x === '}') prof--;
          avancar(x);
          i++;
          continue;
        }
        if (x === c) { i++; break; }
        if (x === '\n' && c !== '`') break; // string quebrada: deixa o resto como código
        s += x;
        avancar(x);
        i++;
      }
      res.push({ linha: ini, texto: s });
      continue;
    }
    avancar(c);
    i++;
  }
  return res;
}

test('nenhum texto da tela cita etapa interna do projeto (Onda N)', () => {
  const achados = [];
  for (const f of arquivos(join(WEB, 'ativos', 'js'), '.js')) {
    for (const { linha, texto } of literais(readFileSync(f, 'utf8'))) {
      if (PROIBIDO.test(texto)) achados.push(`${relative(WEB, f)}:${linha}: ${texto.slice(0, 120)}`);
    }
  }
  const html = readFileSync(join(WEB, 'index.html'), 'utf8').replace(/<!--[\s\S]*?-->/g, '');
  if (PROIBIDO.test(html)) achados.push('index.html: texto com "Onda N"');
  assert.deepEqual(achados, [], `texto visível com etapa interna:\n${achados.join('\n')}`);
});

test('o leitor de literais acha a string e ignora o comentário', () => {
  const r = literais("// Onda 3 no comentário\nconst a = 'entra na Onda 3';\n/* Onda 2 */ const b = `x ${'y'} Onda 4`;");
  assert.deepEqual(r.filter((x) => PROIBIDO.test(x.texto)).map((x) => x.linha), [2, 3]);
});
