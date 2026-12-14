#!/usr/bin/env node
// Refaz a tabela `PORTAL_N1B` de `crates/servico/tests/casca.rs` a partir da árvore
// `crates/servico/web/` (caminho e SHA-256 de cada arquivo), com as mesmas regras do
// `crates/servico/build.rs`: sem arquivo oculto, sem link simbólico, caminhos com `/` em ordem.
//
// Uso (da raiz do repositório):
//   node scripts/portal-n1b.mjs            # regrava a tabela no casca.rs
//   node scripts/portal-n1b.mjs --conferir # só confere; sai 1 se a tabela está velha
//
// Depois de todo merge que mexe em `crates/servico/web/` (o merge automático pode manter o hash
// de um lado para um arquivo que o outro lado mudou).
import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const raizRepo = join(fileURLToPath(new URL('.', import.meta.url)), '..');
const web = join(raizRepo, 'crates', 'servico', 'web');
const casca = join(raizRepo, 'crates', 'servico', 'tests', 'casca.rs');

function percorrer(d, out) {
  for (const nome of readdirSync(d).sort()) {
    const p = join(d, nome);
    if (nome.startsWith('.')) throw new Error(`${p}: oculto em web/ (o build.rs recusa)`);
    const st = lstatSync(p);
    if (st.isSymbolicLink()) throw new Error(`${p}: link simbólico em web/ (o build.rs recusa)`);
    if (st.isDirectory()) percorrer(p, out);
    else out.push(relative(web, p).split(sep).join('/'));
  }
  return out;
}

// Ordem por bytes (a do `sort_unstable` de `&str` no teste e a do build.rs).
const caminhos = percorrer(web, []).sort((a, b) => (Buffer.compare(Buffer.from(a), Buffer.from(b))));
const linhas = caminhos.map((c) => {
  const sha = createHash('sha256').update(readFileSync(join(web, c))).digest('hex');
  return `    (\n        ${JSON.stringify(c)},\n        ${JSON.stringify(sha)},\n    ),\n`;
});

const texto = readFileSync(casca, 'utf8');
const inicio = 'const PORTAL_N1B: &[(&str, &str)] = &[\n';
const i = texto.indexOf(inicio);
if (i < 0 || texto.indexOf(inicio, i + 1) >= 0) {
  throw new Error(`${casca}: não achei uma única "${inicio.trim()}"`);
}
const corpoIni = i + inicio.length;
const fim = texto.indexOf('\n];\n', corpoIni);
if (fim < 0) throw new Error(`${casca}: tabela PORTAL_N1B sem "];"`);
const novo = texto.slice(0, corpoIni) + linhas.join('') + texto.slice(fim + 1);

if (process.argv.includes('--conferir')) {
  if (novo !== texto) {
    console.error(`PORTAL_N1B velha (${caminhos.length} arquivos em web/): rode node scripts/portal-n1b.mjs`);
    process.exit(1);
  }
  console.log(`PORTAL_N1B em dia (${caminhos.length} arquivos).`);
} else {
  if (novo !== texto) writeFileSync(casca, novo);
  console.log(`PORTAL_N1B: ${caminhos.length} arquivos${novo === texto ? ' (sem mudança)' : ' (regravada)'}.`);
}
