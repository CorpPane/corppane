#!/usr/bin/env node
// Confere que a paleta do pacote inicial (Old School, app.css) não repete nenhum valor de uma
// tabela de origem que NÃO fica no repositório. A tabela vem por argumento: qualquer arquivo
// de texto (CSS, JSON, lista) de onde se tiram as cores (#rgb, #rrggbb, rgb(), rgba()) e os valores
// inteiros de sombra (`--sombra-*`, `--veu`, `box-shadow`).
//
//   node scripts/conferir-paleta-origem.mjs --origem /caminho/fora/da/arvore.css
//   node scripts/conferir-paleta-origem.mjs --origem ARQ --arvore   # também varre web, extensão e mobile
//   node scripts/conferir-paleta-origem.mjs --origem ARQ --aceitar '#ffffff,0'
//
// Sai 0 se nada coincide, 1 se coincide (lista arquivo:linha), 2 se o uso está errado ou a origem
// fica dentro da árvore (a lista de origem não pode ser embutida no repositório).

import { readFileSync, readdirSync, statSync, realpathSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), '..');
const APP_CSS = join(RAIZ, 'crates', 'servico', 'web', 'ativos', 'app.css');
/** Onde a tabela antiga já esteve duplicada (extensão, mobile, manifesto) e os derivados da web. */
const PASTAS_ARVORE = [['crates', 'servico', 'web'], ['extensao'], ['mobile', 'ponte'], ['mobile', 'capacitor.config.json']];
const EXT = /\.(css|js|mjs|html|json|webmanifest|svg)$/;

const RE_COR = /#[0-9a-f]{8}\b|#[0-9a-f]{6}\b|#[0-9a-f]{3}\b|rgba?\([^)]*\)/gi;

/** Forma única de uma cor: `#rrggbb` ou `rgba(r,g,b,a)` sem espaços e com alpha sem zeros à toa. */
export function normalizar(cor) {
  const s = String(cor).trim().toLowerCase();
  let m = /^#([0-9a-f]{3})$/.exec(s);
  if (m) return `#${m[1].replace(/(.)/g, '$1$1')}`;
  if (/^#[0-9a-f]{6}$/.test(s)) return s;
  m = /^#([0-9a-f]{6})ff$/.exec(s);
  if (m) return `#${m[1]}`;
  if (/^#[0-9a-f]{8}$/.test(s)) return s;
  m = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)(?:\s*[,/]\s*([\d.]+%?))?\s*\)$/.exec(s);
  if (!m) return s.replace(/\s+/g, '');
  const a = m[4] === undefined ? 1 : m[4].endsWith('%') ? Number(m[4].slice(0, -1)) / 100 : Number(m[4]);
  const [r, g, b] = [m[1], m[2], m[3]].map((x) => Math.round(Number(x)));
  if (a >= 1) return `#${[r, g, b].map((x) => x.toString(16).padStart(2, '0')).join('')}`;
  return `rgba(${r},${g},${b},${+a.toFixed(3)})`;
}

export const coresDe = (texto) => (String(texto).match(RE_COR) || []).map(normalizar);

/** Valores inteiros de sombra e véu (a lista de camadas, normalizada), para pegar a sombra repetida igual. */
export function sombrasDe(texto) {
  const saida = [];
  for (const m of String(texto).matchAll(/(?:--sombra[\w-]*|--veu|box-shadow)\s*:\s*([^;}\n]+)/gi)) {
    saida.push(m[1].trim().toLowerCase().replace(RE_COR, (c) => normalizar(c)).replace(/\s+/g, ' '));
  }
  return saida;
}

/** Os dois primeiros blocos de tokens do app.css, linha a linha: `[{ linha, token, valor }]`. */
export function tokensPadrao(css) {
  const saida = [];
  const linhas = css.split('\n');
  let dentro = false;
  let blocos = 0;
  linhas.forEach((l, i) => {
    if (!dentro && blocos < 2 && /^:root(\[data-tema="escuro"\])?\s*\{\s*$/.test(l)) { dentro = true; return; }
    if (dentro && l.trim() === '}') { dentro = false; blocos += 1; return; }
    const m = dentro && /^\s*(--[\w-]+)\s*:\s*(.+?);?\s*$/.exec(l);
    if (m) saida.push({ linha: i + 1, token: m[1], valor: m[2] });
  });
  return saida;
}

export function conferir({ origem, appCss, aceitar = [] }) {
  const ok = new Set(aceitar.map(normalizar));
  const cores = new Set(coresDe(origem).filter((c) => !ok.has(c)));
  const sombras = new Set(sombrasDe(origem));
  const achados = [];
  for (const t of tokensPadrao(appCss)) {
    for (const c of coresDe(t.valor)) if (cores.has(c)) achados.push({ linha: t.linha, token: t.token, valor: c, tipo: 'cor' });
    for (const s of sombrasDe(`${t.token}: ${t.valor}`)) if (sombras.has(s)) achados.push({ linha: t.linha, token: t.token, valor: s, tipo: 'sombra' });
  }
  return { cores: cores.size, sombras: sombras.size, tokens: tokensPadrao(appCss).length, achados };
}

function arquivos(p) {
  const st = statSync(p);
  if (st.isFile()) return EXT.test(p) ? [p] : [];
  return readdirSync(p).filter((n) => n !== 'node_modules' && !n.startsWith('.')).flatMap((n) => arquivos(join(p, n)));
}

/** Varre a árvore atrás de qualquer cor da origem (fora os dois blocos de tokens, já conferidos). */
export function varrerArvore(origem, aceitar = [], raiz = RAIZ) {
  const ok = new Set(aceitar.map(normalizar));
  const cores = new Set(coresDe(origem).filter((c) => !ok.has(c)));
  const achados = [];
  for (const partes of PASTAS_ARVORE) {
    let lista = [];
    try { lista = arquivos(join(raiz, ...partes)); } catch { continue; }
    for (const arq of lista) {
      readFileSync(arq, 'utf8').split('\n').forEach((l, i) => {
        for (const c of coresDe(l)) if (cores.has(c)) achados.push({ arquivo: relative(raiz, arq), linha: i + 1, valor: c });
      });
    }
  }
  return achados;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2);
  const arg = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : null; };
  const caminho = arg('--origem');
  if (!caminho) { console.error('uso: node scripts/conferir-paleta-origem.mjs --origem <arquivo fora da árvore> [--arvore] [--aceitar "#fff,#000"]'); process.exit(2); }
  const real = realpathSync(resolve(caminho));
  if (real === realpathSync(RAIZ) || real.startsWith(realpathSync(RAIZ) + sep)) { console.error('a tabela de origem não pode ficar dentro do repositório'); process.exit(2); }
  const origem = readFileSync(real, 'utf8');
  const aceitar = (arg('--aceitar') || '').split(',').map((x) => x.trim()).filter(Boolean);
  const r = conferir({ origem, appCss: readFileSync(APP_CSS, 'utf8'), aceitar });
  if (!r.cores) { console.error('nenhuma cor encontrada no arquivo de origem'); process.exit(2); }
  console.log(`origem: ${r.cores} cores e ${r.sombras} sombras; paleta padrão: ${r.tokens} tokens (app.css)`);
  for (const a of r.achados) console.log(`IGUAL  crates/servico/web/ativos/app.css:${a.linha} ${a.token} = ${a.valor} (${a.tipo})`);
  let fora = [];
  if (args.includes('--arvore')) {
    fora = varrerArvore(origem, aceitar).filter((a) => !(a.arquivo.endsWith(join('ativos', 'app.css')) && r.achados.some((x) => x.linha === a.linha)));
    for (const a of fora) console.log(`IGUAL  ${a.arquivo}:${a.linha} = ${a.valor}`);
  }
  const total = r.achados.length + fora.length;
  console.log(total ? `REPROVADO: ${total} valor(es) iguais aos da origem` : 'APROVADO: nenhum valor da paleta padrão coincide com a origem');
  process.exit(total ? 1 : 0);
}
