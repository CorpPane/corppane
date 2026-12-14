#!/usr/bin/env node
// Valida docs/api-v1.schema.json contra o código, sem cargo (Z11, C-26).
//
// Confere:
//   1. os `paths` do esquema são exatamente `api_v1::ROTAS` (lido do fonte Rust);
//   2. toda `$ref` local (`#/...`) aponta para algo que existe (nada pendurado);
//   3. todo `components.schemas` declarado é alcançável (só aviso);
//   4. todo marcador `{x}` de `ROTAS` tem `.replace("{x}", …)` no ct17 e no ps_g2
//      de `crates/servico/tests/casca.rs` (o marcador sem troca vira caminho literal);
//   5. todo `"/api/v1…"` dentro de `.route(` nos `crates/servico/src/*.rs` está em `ROTAS`
//      (o mesmo que o M5 de `tests/i2_costura.rs` confere em Rust; o nome do marcador não conta:
//      o axum casa `{s}` e `{sessao}` igual);
//   6. todo marcador `{x}` de um path está declarado em `parameters` (`in: path`) da operação.
//   7. lendo o handler de cada `.route("/api/v1…")` (o corpo da função e, por nome, as funções
//      que ela chama no mesmo arquivo, nos `use crate::<mod>::…` e em `crate::<mod>::f`):
//      a. handler `nao_ligado`/`nao_ligado_publico`, ou sem nenhum `Ok(` e terminando em
//         `erro_nao_ligado`/`nao_ligado_*` → o esquema tem 501 e nenhum 2xx;
//         handler que pode dar `erro_nao_ligado` → o esquema tem 501;
//      b. `json_corpo(`/`json_corpo_mudo(` → `requestBody` e 400;
//      c. `exigir_acao` (direto ou por ajudante) → parâmetro `X-Nucleo-Acao`;
//         `exigir_chave_idempotencia` → `Idempotency-Key` obrigatória; `chave_idempotencia`/
//         `com_idempotencia` → `Idempotency-Key` declarada;
//      d. handler que devolve `Sse` → 200 em `text/event-stream`;
//      e. todo status 4xx/5xx literal que o handler emite (`ErroApi::novo(NNN`, `invalido`,
//         `proibido`, `nao_encontrado`, `StatusCode::…`, `ator()?` → 401) está nas `responses`;
//         os que vêm de mapeadores de erro de domínio (`erro_c3`, `e7`…) não são vistos aqui;
//      h. query lida pelo nome (`qs.get("x")`, `…param(qs, "x")`) e cabeçalhos de contrato
//         (`If-Match`, `Range`, `Upload-*`, `Last-Event-ID`) lidos → declarados no esquema;
//      f. (aviso) 2xx do esquema que o handler não mostra (`StatusCode::…` ou `Json(`);
//      g. handler sem mapeador de erro dinâmico (`ErroApi::novo(<variável>`, `from_u16`):
//         todo 4xx/5xx do esquema é emitido por ele (fora 401, 403, 413 e 503, que o filtro
//         ou a falha interna dão). `X-Nucleo-Acao` só é cobrado fora de GET/HEAD (os ajudantes
//         de terminal e navegador só o exigem em mutação).
//      O que a análise não resolve (handler fora de `src/`, fechamento) sai listado como aviso.
//
// Uso (da raiz do repositório): node scripts/validar-esquema-api-v1.mjs [--raiz <dir>] [--json-handlers <saida.json>] [--gerar-so-servidor]
// (`--json-handlers` grava o que a etapa 7 leu de cada handler, para conferir à mão.)
// Rodar de novo depois de cada fatia que ligar rota nova (M1-WIRE, S2-WIRE, A-3a...).
// Sai com 1 se 1, 2, 4, 5, 6 ou 7a-7e, 7g, 7h falharem.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
const iRaiz = args.indexOf('--raiz');
const raiz = iRaiz >= 0 ? path.resolve(args[iRaiz + 1]) : path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ler = (rel) => fs.readFileSync(path.join(raiz, rel), 'utf8');

const METODOS = ['get', 'put', 'post', 'delete', 'patch', 'head', 'options', 'trace'];
let falhas = 0;
const falha = (msg) => { falhas += 1; console.log(`FALHA ${msg}`); };
// ---------------------------------------------------------------- análise dos handlers (texto)
const STATUS_NOMES = { OK: 200, CREATED: 201, ACCEPTED: 202, NO_CONTENT: 204, PARTIAL_CONTENT: 206, NOT_MODIFIED: 304, BAD_REQUEST: 400, UNAUTHORIZED: 401, FORBIDDEN: 403, NOT_FOUND: 404, CONFLICT: 409, GONE: 410, PAYLOAD_TOO_LARGE: 413, UNSUPPORTED_MEDIA_TYPE: 415, RANGE_NOT_SATISFIABLE: 416, UNPROCESSABLE_ENTITY: 422, TOO_MANY_REQUESTS: 429, NOT_IMPLEMENTED: 501, BAD_GATEWAY: 502, SERVICE_UNAVAILABLE: 503, INSUFFICIENT_STORAGE: 507 };

// Folhas conhecidas (i2_comum, api.rs, navegador.rs): o que cada uma acrescenta.
const FOLHAS = {
  json_corpo: { json: true, st: [400] },
  json_corpo_mudo: { json: true, st: [400] },
  exigir_acao: { acao: true, st: [403] },
  validar_cabecalho_acao: { acao: true, st: [403] },
  exigir_chave_idempotencia: { idem: 'obrigatoria', st: [400] },
  chave_idempotencia: { idem: 'opcional', st: [400] },
  com_idempotencia: { idem: 'opcional', st: [409] },
  erro_nao_ligado: { st: [501], nl: true },
  nao_ligado: { st: [501], nl: true },
  nao_ligado_publico: { st: [501], nl: true },
  interno: { st: [] },
  muitos: { st: [429] },
  muitos_em: { st: [429] },
};


function funcoesDo(texto) {
  const fns = new Map();
  const linhas = texto.split('\n');
  let atual = null, corpo = [];
  const fecha = () => { if (atual && !fns.has(atual)) fns.set(atual, corpo.join('\n')); atual = null; corpo = []; };
  for (const l of linhas) {
    const m = l.match(/^(?:pub(?:\([^)]*\))? )?(?:async )?fn (\w+)\s*[<(]/);
    if (m) { fecha(); atual = m[1]; corpo = [l]; continue; }
    if (/^(#\[|impl\b|struct |enum |const |static |mod |pub (struct|enum|const|static|mod|type) |type |use |pub use )/.test(l)) { fecha(); continue; }
    if (atual) corpo.push(l);
  }
  fecha();
  return fns;
}

function analisarHandlers(raiz) {
  const dir = path.join(raiz, 'crates/servico/src');
  const arquivos = fs.readdirSync(dir).filter((n) => n.endsWith('.rs'));
  const textos = new Map(), fnsPor = new Map(), importsPor = new Map();
  for (const n of arquivos) {
    const t = semComentarios(fs.readFileSync(path.join(dir, n), 'utf8'));
    // corta o mod de testes
    const iTest = t.search(/\n#\[cfg\(test\)\]\s*\nmod /);
    const tt = iTest >= 0 ? t.slice(0, iTest) : t;
    textos.set(n, tt);
    fnsPor.set(n.replace(/\.rs$/, ''), funcoesDo(tt));
    const imp = new Map();
    for (const u of tt.matchAll(/use crate::(\w+)::\{([^}]*)\}/g)) for (const nome of u[2].split(',').map((s) => s.trim().split(' as ')[0]).filter(Boolean)) imp.set(nome, u[1]);
    for (const u of tt.matchAll(/use crate::(\w+)::(\w+);/g)) imp.set(u[2], u[1]);
    importsPor.set(n.replace(/\.rs$/, ''), imp);
  }
  const memo = new Map();
  function resolver(mod, nome) {
    if (fnsPor.get(mod)?.has(nome)) return [mod, nome];
    const im = importsPor.get(mod)?.get(nome);
    if (im && fnsPor.get(im)?.has(nome)) return [im, nome];
    return null;
  }
  // traços de uma função: {json, acao, idem, sse, st:Set, nl, ok, chamadas indiretas}
  function tracos(mod, nome, prof = 0, pilha = new Set()) {
    const k = `${mod}::${nome}`;
    if (memo.has(k)) return memo.get(k);
    const r = { query: new Set(), cabs: new Set(), ok2xx: new Set(), ok2xxChamadas: new Set(), codigos: new Map(), dinamico: false, structCorpo: null, json: false, acao: false, idem: null, sse: false, st: new Set(), nl: false, temOk: false, sempre501: false, indiretos: new Set() };
    if (FOLHAS[nome]) { const f = FOLHAS[nome]; Object.assign(r, { json: !!f.json, acao: !!f.acao, idem: f.idem || null, nl: !!f.nl }); f.st.forEach((s) => r.st.add(s)); r.sempre501 = !!f.nl && (nome !== 'erro_nao_ligado' ? true : true); memo.set(k, r); return r; }
    const corpo = fnsPor.get(mod)?.get(nome);
    if (!corpo || pilha.has(k) || prof > 6) { memo.set(k, r); return r; }
    pilha.add(k);
    for (const m of corpo.matchAll(/ErroApi::novo\(\s*(\d{3}),\s*"([^"]+)"/g)) { r.st.add(Number(m[1])); if (!r.codigos.has(Number(m[1]))) r.codigos.set(Number(m[1]), new Set()); r.codigos.get(Number(m[1])).add(m[2]); }
    for (const m of corpo.matchAll(/ErroApi::novo\(\s*(\d{3})\s*,\s*[A-Z_][A-Z0-9_:]*/g)) r.st.add(Number(m[1]));
    // status que não é literal: variável, `from_u16`, outro construtor de `ErroApi`, ou um erro
    // recebido e devolvido (`Err(e)`).
    if (/ErroApi::novo\(\s*[a-z_]|StatusCode::from_u16\(|ErroApi::(?!novo\b|invalido\b|proibido\b|nao_encontrado\b|interno\b)\w+\(|\bErr\(\s*[a-z_]\w*\s*\)/.test(corpo)) r.dinamico = true;
    const mc = corpo.match(/let\s+(?:mut\s+)?\w+\s*:\s*([A-Z]\w+)\s*=\s*(?:\w+::)*(?:json_corpo|json_corpo_mudo|tipado|corpo_sem_eco|\w*corpo\w*)\s*(?:::<[^>]*>)?\(/); if (mc) r.structCorpo = [mod, mc[1]];
    // query lida pelo nome (`qs.get("x")`, `texto_param(qs, "x")`, `param(&qs, "x")`)
    for (const m of corpo.matchAll(/\b(?:qs|query|consulta|params)\.get\(\s*"([a-z_][a-z0-9_]*)"/g)) r.query.add(m[1]);
    for (const m of corpo.matchAll(/\b\w*param\w*\(\s*&?(?:qs|query|consulta|params)\s*,\s*"([a-z_][a-z0-9_]*)"/g)) r.query.add(m[1]);
    // cabeçalhos de contrato lidos pelo handler
    for (const m of corpo.matchAll(/\.get\(\s*header::(IF_MATCH|IF_NONE_MATCH|RANGE|IF_RANGE)\s*\)/g)) r.cabs.add(m[1].toLowerCase().replace(/_/g, '-'));
    for (const m of corpo.matchAll(/\.get\(\s*"((?:upload|last-event|if)-[a-z-]+)"\s*\)/g)) r.cabs.add(m[1]);
    if (/ErroApi::invalido\(/.test(corpo)) r.st.add(400);
    if (/ErroApi::proibido\(/.test(corpo)) r.st.add(403);
    if (/ErroApi::nao_encontrado\(/.test(corpo)) r.st.add(404);
    if (/\.ator\(\)\?/.test(corpo)) r.st.add(401);
    // extratores do axum que recusam com 400 (o filtro passa 422 para 400)
    if (/\b(?:Query|axum::extract::Query|Json|axum::Json)<[^>]*>\s*[,)]/.test(corpo.split('{')[0])) r.st.add(400);
    for (const m of corpo.matchAll(/StatusCode::([A-Z_]+)/g)) { const s = STATUS_NOMES[m[1]]; if (s >= 400) r.st.add(s); else if (s >= 200 && s < 300) r.ok2xx.add(s); }
    if (/\bJson\(|\bapi::ok\(|\bok\(json!|json_ok\(|ok_json\(/.test(corpo)) r.ok2xx.add(200);
    if (/\bSse\b|text\/event-stream/.test(corpo)) r.sse = true;
    r.temOk = /\bOk\(/.test(corpo) || /\.into_response\(\)/.test(corpo) && !/Err\(/.test(corpo);
    // corpo sem nenhum Ok(...) que termina numa chamada: herda o "sempre 501" das chamadas
    const chamadas = [...corpo.matchAll(/(?:\bcrate::(\w+)::|\b(\w+)::)?\b([a-z_][a-z0-9_]*)\s*(?:::<[^>]*>)?\(/g)];
    // referência a função sem parênteses: `map_err(erro_c3)`, `ok_or_else(indisponivel)`…
    for (const m of corpo.matchAll(/\.(?:map_err|ok_or_else|unwrap_or_else|or_else)\(\s*(?:crate::(\w+)::|(\w+)::)?([a-z_][a-z0-9_]*)\s*\)/g)) chamadas.push([m[0], m[1], m[2], m[3]]);
    // `?` direto num método (`x.f(..)?`, `x.f(..).await?`) sem `map_err`: o erro vem de fora
    // do texto lido (tipo do método), então o conjunto de status não é fechado.
    for (const m of corpo.matchAll(/\.([a-z_][a-z0-9_]*)\((?:[^()]|\([^()]*\))*\)\s*(?:\.await)?\s*\?/g)) if (!['ator', 'map_err', 'ok_or_else', 'ok_or', 'map', 'and_then', 'or_else', 'unwrap_or_else'].includes(m[1])) r.dinamico = true;
    // `?` numa função que a leitura não resolve (outro crate, `comandos::…` sem arquivo): idem.
    for (const m of corpo.matchAll(/(?<![.\w])((?:\w+::)*)([a-z_][a-z0-9_]*)\((?:[^()]|\([^()]*\))*\)\s*(?:\.await)?\s*\?/g)) {
      const q2 = m[1].split('::').filter((s) => s && s !== 'crate' && s !== 'self' && s !== 'super').pop();
      const ok2 = FOLHAS[m[2]] || (q2 ? fnsPor.get(q2)?.has(m[2]) : resolver(mod, m[2]));
      if (!ok2 && !['Ok', 'Some', 'Err'].includes(m[2])) r.dinamico = true;
    }
    let algumSempre501 = false;
    for (const c of chamadas) {
      const qual = c[1] || (c[2] && fnsPor.has(c[2]) ? c[2] : null);
      const nomeC = c[3];
      if (nomeC === nome) continue;
      let alvo = null;
      if (FOLHAS[nomeC]) alvo = [mod, nomeC];
      else if (qual && fnsPor.get(qual)?.has(nomeC)) alvo = [qual, nomeC];
      else alvo = resolver(mod, nomeC);
      if (!alvo) continue;
      const t = tracos(alvo[0], alvo[1], prof + 1, pilha);
      r.json ||= t.json; r.acao ||= t.acao; r.sse ||= t.sse; r.nl ||= t.nl;
      if (t.idem === 'obrigatoria' || (t.idem && !r.idem)) r.idem = t.idem === 'obrigatoria' ? 'obrigatoria' : (r.idem || t.idem);
      t.st.forEach((s) => r.st.add(s)); t.ok2xx.forEach((s) => r.ok2xxChamadas.add(s));
      for (const [s, cs] of t.codigos) { if (!r.codigos.has(s)) r.codigos.set(s, new Set()); cs.forEach((c2) => r.codigos.get(s).add(c2)); }
      r.dinamico ||= t.dinamico;
      t.query.forEach((q) => r.query.add(q)); t.cabs.forEach((c2) => r.cabs.add(c2));
      if (!r.structCorpo && t.structCorpo) r.structCorpo = t.structCorpo;
      if (t.sempre501) algumSempre501 = true;
    }
    // 2xx: os do próprio corpo; se ele não mostra nenhum, os das funções que chama.
    if (r.ok2xx.size === 0) r.ok2xxChamadas.forEach((s) => r.ok2xx.add(s));
    if (r.st.has(501) || r.nl) r.nl = true;
    r.sempre501 = !r.temOk && (algumSempre501 || /erro_nao_ligado\(\)|nao_ligado_por\(/.test(corpo));
    pilha.delete(k);
    memo.set(k, r);
    return r;
  }
  // rotas
  const rotas = [];
  for (const [n, t] of textos) {
    const mod = n.replace(/\.rs$/, '');
    const re = /\.route\(\s*"(\/api\/v1[^"]*)",\s*/g; let m;
    while ((m = re.exec(t))) {
      // argumento do método: até o parêntese que fecha o .route(
      let i = re.lastIndex, prof = 1;
      for (; i < t.length && prof > 0; i += 1) { if (t[i] === '(') prof += 1; else if (t[i] === ')') prof -= 1; }
      const arg = t.slice(re.lastIndex, i - 1);
      for (const h of arg.matchAll(/\b(get|post|put|patch|delete|head)\(\s*([\w:]+)\s*\)/g)) {
        const metodo = h[1].toUpperCase(); const ref = h[2];
        const partes = ref.split('::'); const nomeH = partes.pop();
        const qual = partes.filter((p) => p !== 'crate' && p !== 'self' && p !== 'super').pop();
        const alvo = FOLHAS[nomeH] ? [mod, nomeH] : (qual && fnsPor.get(qual)?.has(nomeH) ? [qual, nomeH] : resolver(mod, nomeH));
        rotas.push({ arquivo: n, metodo, caminho: m[1], handler: ref, modHandler: alvo ? alvo[0] : null, tracos: alvo ? tracos(alvo[0], alvo[1]) : null });
      }
      for (const h of arg.matchAll(/\b(get|post|put|patch|delete|head)\(\s*(\|[^|]*\||move\s*\|)/g)) rotas.push({ arquivo: n, metodo: h[1].toUpperCase(), caminho: m[1], handler: '(fechamento)', tracos: null });
    }
  }
  rotas.textos = textos;
  return rotas;
}

// Tira comentários `//` de linha (fora de string) do fonte Rust.
function semComentarios(fonte) {
  return fonte.split('\n').map((linha) => {
    let dentro = false;
    for (let i = 0; i < linha.length; i += 1) {
      const c = linha[i];
      if (c === '\\' && dentro) { i += 1; continue; }
      if (c === '"') dentro = !dentro;
      if (!dentro && c === '/' && linha[i + 1] === '/') return linha.slice(0, i);
    }
    return linha;
  }).join('\n');
}

// Lê `pub const ROTAS: &[(&str, &str)] = &[ ... ];` de um arquivo Rust.
function rotasDoFonte(rel) {
  const fonte = semComentarios(ler(rel));
  const ini = fonte.search(/pub(?:\([^)]*\))?\s+const\s+ROTAS\s*:\s*&\[\(&str,\s*&str\)\]\s*=\s*&\[/);
  if (ini < 0) return null;
  const abre = fonte.indexOf('&[', fonte.indexOf('=', ini)) + 2;
  let prof = 1, i = abre;
  for (; i < fonte.length && prof > 0; i += 1) {
    if (fonte[i] === '"') { i += 1; while (i < fonte.length && fonte[i] !== '"') { if (fonte[i] === '\\') i += 1; i += 1; } continue; }
    if (fonte[i] === '[') prof += 1;
    if (fonte[i] === ']') prof -= 1;
  }
  const corpo = fonte.slice(abre, i - 1);
  return [...corpo.matchAll(/\(\s*"([A-Z]+)"\s*,\s*"([^"]+)"\s*,?\s*\)/g)].map((m) => [m[1], m[2]]);
}

// ---------------------------------------------------------------- 1. paths == ROTAS
const rotas = rotasDoFonte('crates/servico/src/api_v1.rs');
if (!rotas || rotas.length === 0) { console.log('FALHA não achei api_v1::ROTAS'); process.exit(1); }
const chave = ([m, c]) => `${m} ${c}`;
const codigo = new Set();
for (const r of rotas) {
  if (codigo.has(chave(r))) falha(`ROTAS repete ${chave(r)}`);
  codigo.add(chave(r));
}
const esquema = JSON.parse(ler('docs/api-v1.schema.json'));
if (!String(esquema.openapi || '').startsWith('3.1')) falha(`openapi = ${esquema.openapi} (esperado 3.1.x)`);
const doc = new Set();
for (const [caminho, ops] of Object.entries(esquema.paths || {})) {
  for (const [metodo, op] of Object.entries(ops)) {
    if (!METODOS.includes(metodo)) continue;
    doc.add(`${metodo.toUpperCase()} ${caminho}`);
    if (!op || typeof op.responses !== 'object') falha(`${metodo.toUpperCase()} ${caminho} sem responses`);
  }
}
const soCodigo = [...codigo].filter((k) => !doc.has(k)).sort();
const soDoc = [...doc].filter((k) => !codigo.has(k)).sort();
for (const k of soCodigo) falha(`em ROTAS e fora do esquema: ${k}`);
for (const k of soDoc) falha(`no esquema e fora de ROTAS: ${k}`);
console.log(`1. paths x ROTAS: ROTAS=${codigo.size} esquema=${doc.size} só-código=${soCodigo.length} só-esquema=${soDoc.length}`);

// ---------------------------------------------------------------- 2. $ref penduradas
const refs = new Map();
(function andar(no, onde) {
  if (Array.isArray(no)) { no.forEach((x, i) => andar(x, `${onde}/${i}`)); return; }
  if (no && typeof no === 'object') {
    for (const [k, v] of Object.entries(no)) {
      if (k === '$ref' && typeof v === 'string') { if (!refs.has(v)) refs.set(v, onde); }
      else andar(v, `${onde}/${k}`);
    }
  }
})(esquema, '#');
const resolver = (ponteiro) => ponteiro.slice(2).split('/').map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'))
  .reduce((acc, p) => (acc && Object.prototype.hasOwnProperty.call(acc, p) ? acc[p] : undefined), esquema);
let penduradas = 0;
for (const [ref, onde] of refs) {
  if (!ref.startsWith('#/')) { falha(`$ref não local ${ref} em ${onde}`); penduradas += 1; continue; }
  if (resolver(ref) === undefined) { falha(`$ref pendurada ${ref} (primeira em ${onde})`); penduradas += 1; }
}
console.log(`2. $ref: ${refs.size} alvos distintos, ${penduradas} pendurados`);

// ---------------------------------------------------------------- 3. schemas sem uso (aviso)
const usados = new Set([...refs.keys()].filter((r) => r.startsWith('#/components/schemas/')).map((r) => r.split('/')[3]));
const declarados = Object.keys(esquema.components?.schemas || {});
const semUso = declarados.filter((n) => !usados.has(n));
console.log(`3. components.schemas: ${declarados.length} declarados, ${semUso.length} sem referência${semUso.length ? ` (aviso: ${semUso.join(', ')})` : ''}`);

// ---------------------------------------------------------------- 4. marcadores no ct17/ps_g2
const marcadores = new Set(rotas.flatMap(([, c]) => [...c.matchAll(/\{([^}]+)\}/g)].map((m) => m[1])));
const casca = ler('crates/servico/tests/casca.rs');
const blocoDe = (nomeFn) => {
  const i = casca.indexOf(`fn ${nomeFn}(`);
  if (i < 0) return '';
  const fim = casca.indexOf('\n}\n', i);
  return casca.slice(i, fim < 0 ? undefined : fim);
};
for (const nomeFn of ['ct17_esquema_confere_com_as_rotas', 'ps_g2_cabecalhos_fechados_por_rota']) {
  const bloco = blocoDe(nomeFn);
  if (!bloco) { falha(`casca.rs sem fn ${nomeFn}`); continue; }
  const trocados = new Set([...bloco.matchAll(/\.replace\("\{([^}]+)\}"/g)].map((m) => m[1]));
  const faltam = [...marcadores].filter((x) => !trocados.has(x));
  for (const x of faltam) falha(`casca.rs ${nomeFn} não troca o marcador {${x}}`);
  console.log(`4. ${nomeFn}: ${marcadores.size} marcadores em ROTAS, ${faltam.length} sem troca`);
}

// ---------------------------------------------------------------- 5. .route("/api/v1…") ∈ ROTAS
const dirSrc = 'crates/servico/src';
const forma = (c) => c.replace(/\{[^}]+\}/g, '{}');
const global = new Set(rotas.map(([, c]) => forma(c)));
let rotasRoute = 0, foraRotas = 0;
for (const nome of fs.readdirSync(path.join(raiz, dirSrc)).filter((n) => n.endsWith('.rs')).sort()) {
  const fonte = semComentarios(ler(`${dirSrc}/${nome}`));
  const caminhos = [...fonte.matchAll(/\.route\(\s*"(\/api\/v1[^"]*)"/g)].map((m) => m[1]);
  if (caminhos.length === 0) continue;
  const doArquivo = rotasDoFonte(`${dirSrc}/${nome}`);
  const conjunto = new Set((doArquivo || []).map(([, c]) => forma(c)));
  for (const c of caminhos) {
    rotasRoute += 1;
    if (!global.has(forma(c))) { foraRotas += 1; falha(`${nome}: .route("${c}") fora de api_v1::ROTAS`); }
    else if (doArquivo && !conjunto.has(forma(c))) { foraRotas += 1; falha(`${nome}: .route("${c}") fora do ROTAS do próprio arquivo`); }
  }
  // O ROTAS do arquivo tem de estar todo em api_v1::ROTAS.
  if (doArquivo && nome !== 'api_v1.rs') {
    for (const r of doArquivo) if (!codigo.has(chave(r))) falha(`${nome}: ROTAS do arquivo traz ${chave(r)}, fora de api_v1::ROTAS`);
  }
}
console.log(`5. .route("/api/v1…") nos src/*.rs: ${rotasRoute} caminhos, ${foraRotas} fora de ROTAS`);

// ---------------------------------------------------------------- 6. parâmetros de caminho
let semParametro = 0;
for (const [caminho, ops] of Object.entries(esquema.paths || {})) {
  const nomes = [...caminho.matchAll(/\{([^}]+)\}/g)].map((m) => m[1]);
  for (const [metodo, op] of Object.entries(ops)) {
    if (!METODOS.includes(metodo)) continue;
    const declarados = new Set([...(ops.parameters || []), ...(op.parameters || [])].filter((x) => x && x.in === 'path').map((x) => x.name));
    for (const x of nomes) if (!declarados.has(x)) { semParametro += 1; falha(`${metodo.toUpperCase()} ${caminho} sem parâmetro de caminho {${x}}`); }
  }
}
console.log(`6. parâmetros de caminho: ${semParametro} marcadores sem declaração`);

// ---------------------------------------------------------------- 7. handlers × esquema
const rotasH = analisarHandlers(raiz);
const porForma = new Map(rotas.map(([m, c]) => [`${m} ${forma(c)}`, c]));
const cont7 = { a: 0, a2: 0, b: 0, c: 0, d: 0, e: 0, f: 0, g: 0, h: 0 };
const indiretos = [];
const statusDe = (op) => Object.keys(op?.responses || {}).filter((k) => /^\d{3}$/.test(k)).map(Number);
const cab = (op, ops, nome) => [...(ops.parameters || []), ...(op.parameters || [])].find((x) => x && x.in === 'header' && String(x.name).toLowerCase() === nome.toLowerCase());
for (const x of rotasH) {
  const real = porForma.get(`${x.metodo} ${forma(x.caminho)}`);
  if (!real) continue; // já acusado na etapa 5
  const ops = esquema.paths[real] || {};
  const op = ops[x.metodo.toLowerCase()];
  if (!op) continue; // já acusado na etapa 1
  const k = `${x.metodo} ${real}`;
  if (!x.tracos) { indiretos.push(`${k} (${x.arquivo}: ${x.handler})`); continue; }
  const t = x.tracos; const st = statusDe(op);
  const doisXX = st.filter((s) => s >= 200 && s < 300);
  if (t.sempre501) {
    if (!st.includes(501)) { cont7.a += 1; falha(`7a ${k}: handler sempre 501 e o esquema não tem 501`); }
    if (doisXX.length) { cont7.a += 1; falha(`7a ${k}: handler sempre 501 e o esquema tem ${doisXX.join('/')}`); }
  } else if (t.nl && !st.includes(501)) { cont7.a2 += 1; falha(`7a ${k}: handler pode dar 501 servidor.nao_ligado e o esquema não tem 501`); }
  if (t.json) {
    if (!op.requestBody) { cont7.b += 1; falha(`7b ${k}: handler lê JSON e o esquema não tem requestBody`); }
    if (!st.includes(400)) { cont7.b += 1; falha(`7b ${k}: handler lê JSON e o esquema não tem 400`); }
  }
  if (t.acao && !['GET', 'HEAD'].includes(x.metodo) && !cab(op, ops, 'X-Nucleo-Acao')) { cont7.c += 1; falha(`7c ${k}: handler exige X-Nucleo-Acao e o esquema não declara`); }
  if (t.idem) {
    const p = cab(op, ops, 'Idempotency-Key');
    if (!p) { cont7.c += 1; falha(`7c ${k}: handler lê Idempotency-Key e o esquema não declara`); }
    else if (t.idem === 'obrigatoria' && p.required !== true) { cont7.c += 1; falha(`7c ${k}: Idempotency-Key obrigatória no handler e opcional no esquema`); }
  }
  if (t.sse && !t.sempre501) {
    const c200 = op.responses?.['200']?.content || {};
    if (!c200['text/event-stream']) { cont7.d += 1; falha(`7d ${k}: handler devolve Sse e o 200 não é text/event-stream`); }
  }
  for (const s of [...t.st].filter((s) => s >= 400).sort()) {
    if (!st.includes(s)) { cont7.e += 1; falha(`7e ${k}: handler emite ${s} e o esquema não tem`); }
  }
  for (const q of t.query) if (![...(ops.parameters || []), ...(op.parameters || [])].some((p) => p && p.in === 'query' && p.name === q)) { cont7.h += 1; falha(`7h ${k}: handler lê ?${q}= e o esquema não declara`); }
  for (const c2 of t.cabs) if (!cab(op, ops, c2)) { cont7.h += 1; falha(`7h ${k}: handler lê o cabeçalho ${c2} e o esquema não declara`); }
  if (!t.dinamico) {
    // 401 (login), 403 (origem/S-44 do filtro), 413 (teto de corpo do filtro) e 503 (falha
    // interna) podem vir de fora do handler.
    const doFiltro = new Set([401, 403, 413, 503]);
    for (const s of st.filter((s) => s >= 400)) if (!t.st.has(s) && !doFiltro.has(s)) { cont7.g += 1; falha(`7g ${k}: o esquema tem ${s} e o handler não emite`); }
  }
  if (!t.sempre501 && t.ok2xx.size) {
    for (const s of doisXX) if (!t.ok2xx.has(s)) { cont7.f += 1; console.log(`AVISO 7f ${k}: o esquema tem ${s} e o handler só mostra ${[...t.ok2xx].join('/')}`); }
  }
}
for (const i of indiretos) console.log(`AVISO 7 handler não resolvido por texto: ${i}`);
const iJson = args.indexOf('--json-handlers');
if (iJson >= 0) {
  const sai = rotasH.map((x) => ({ arquivo: x.arquivo, metodo: x.metodo, caminho: porForma.get(`${x.metodo} ${forma(x.caminho)}`) || x.caminho, handler: x.handler,
    tracos: x.tracos && { ...x.tracos, st: [...x.tracos.st].sort(), ok2xx: [...x.tracos.ok2xx], query: [...x.tracos.query], cabs: [...x.tracos.cabs], ok2xxChamadas: undefined, indiretos: undefined, codigos: Object.fromEntries([...x.tracos.codigos].map(([s, c]) => [s, [...c].sort()])) } }));
  fs.writeFileSync(args[iJson + 1], JSON.stringify(sai, null, 1));
}
console.log(`7. handlers: ${rotasH.length} (método, rota) lidos, ${indiretos.length} não resolvidos; a=${cont7.a} a(501 possível)=${cont7.a2} b=${cont7.b} c=${cont7.c} d=${cont7.d} e=${cont7.e} g=${cont7.g} h=${cont7.h} f(aviso)=${cont7.f}`);

// ---------------------------------------------------------------- 8. portal-testes/so-servidor.json
// O teste de cobertura do portal (`unidade.test.mjs`, "toda operação JSON de api-v1 responde
// exatamente no formato do esquema") cobra que toda operação com 200/201 application/json seja
// exercida no servidor simulado OU esteja em `portal-testes/so-servidor.json`. Aqui se confere o
// que é mecânico sem rodar o simulado: (a) toda entrada do arquivo existe no esquema, é JSON 200/201
// e não tem rota no simulado; (b) toda operação JSON 200/201 sem rota no simulado está no arquivo,
// com o dono certo (módulo cujo `ROTAS` a declara; senão o módulo onde está a função do handler).
// `--gerar-so-servidor` regrava o arquivo a partir dessa mesma conta.
const SO_SERVIDOR_REL = 'portal-testes/so-servidor.json';
const SIM_DIR_REL = 'portal-testes/servidor-simulado';
function rotasDoSimulado() {
  const dirSim = path.join(raiz, SIM_DIR_REL);
  const r = new Set();
  for (const nome of fs.readdirSync(dirSim).filter((x) => x.endsWith('.mjs')).sort()) {
    const fonte = ler(`${SIM_DIR_REL}/${nome}`);
    for (const m of fonte.matchAll(/\brota\(\s*'([A-Z]+)'\s*,\s*'([^']+)'/g)) r.add(`${m[1]} ${m[2].replace(/\((?:\[\^\/\]\+|\\\\d\+)\)/g, '{}')}`);
    // rotas tratadas fora da tabela `rota(...)` (antes da autenticação)
    for (const m of fonte.matchAll(/caminho === '(\/api\/v1\/[^']+)' && metodo === '([A-Z]+)'/g)) r.add(`${m[2]} ${m[1]}`);
  }
  return r;
}
function donosDasRotas() {
  const dono = new Map();
  for (const n of fs.readdirSync(path.join(raiz, dirSrc)).filter((x) => x.endsWith('.rs') && x !== 'api_v1.rs').sort()) {
    for (const [m, c] of rotasDoFonte(`${dirSrc}/${n}`) || []) if (!dono.has(`${m} ${c}`)) dono.set(`${m} ${c}`, n.replace(/\.rs$/, ''));
  }
  for (const x of rotasH) {
    const c = porForma.get(`${x.metodo} ${forma(x.caminho)}`) || x.caminho;
    if (!dono.has(`${x.metodo} ${c}`)) dono.set(`${x.metodo} ${c}`, x.modHandler || x.arquivo.replace(/\.rs$/, ''));
  }
  return dono;
}
const jsonOk = (op) => { const r = op?.responses?.['200'] || op?.responses?.['201']; return Boolean(r && r.content && r.content['application/json']); };
const simRotas = rotasDoSimulado();
const donos = donosDasRotas();
const esperado = [];
const jsonOps = new Set();
for (const [caminho, ops] of Object.entries(esquema.paths || {})) {
  for (const [metodo, op] of Object.entries(ops)) {
    if (!METODOS.includes(metodo) || !jsonOk(op)) continue;
    const k = `${metodo.toUpperCase()} ${caminho}`;
    jsonOps.add(k);
    if (simRotas.has(`${metodo.toUpperCase()} ${forma(caminho)}`)) continue;
    esperado.push({ op: k, dono: donos.get(k) || '?' });
  }
}
esperado.sort((a, b) => (a.dono === b.dono ? a.op.localeCompare(b.op) : a.dono.localeCompare(b.dono)));
for (const e of esperado) if (e.dono === '?') falha(`8 ${e.op}: sem dono (nem em ROTAS de módulo nem em .route de src/*.rs)`);
const iGerar = args.indexOf('--gerar-so-servidor');
if (iGerar >= 0) {
  const saida = {
    _leia: 'Gerado por `node scripts/validar-esquema-api-v1.mjs --gerar-so-servidor`; não edite à mão. Operações api-v1 com 200/201 application/json que o servidor simulado do portal não tem e que só os testes Rust cobrem; `dono` é o módulo de crates/servico/src que as declara. O teste de cobertura de portal-testes/unidade.test.mjs lê esta lista.',
    operacoes: esperado,
  };
  fs.writeFileSync(path.join(raiz, SO_SERVIDOR_REL), `${JSON.stringify(saida, null, 2)}\n`);
  console.log(`8. ${SO_SERVIDOR_REL} regravado: ${esperado.length} operações`);
} else {
  let lista = null;
  try { lista = JSON.parse(ler(SO_SERVIDOR_REL)); } catch (e) { falha(`8 não li ${SO_SERVIDOR_REL}: ${e.message}`); }
  const ops = Array.isArray(lista?.operacoes) ? lista.operacoes : [];
  if (lista && !Array.isArray(lista.operacoes)) falha(`8 ${SO_SERVIDOR_REL} sem "operacoes"`);
  const noArq = new Map();
  let ruins = 0;
  for (const e of ops) {
    if (noArq.has(e.op)) { ruins += 1; falha(`8 repetida no arquivo: ${e.op}`); }
    noArq.set(e.op, e.dono);
    const [m, c] = String(e.op).split(' ');
    if (!doc.has(e.op)) { ruins += 1; falha(`8 no arquivo e fora do esquema: ${e.op}`); } else if (!jsonOps.has(e.op)) { ruins += 1; falha(`8 no arquivo e sem 200/201 application/json no esquema: ${e.op}`); } else if (simRotas.has(`${m} ${forma(c)}`)) { ruins += 1; falha(`8 no arquivo e com rota no simulado (tire da lista): ${e.op}`); }
  }
  let faltando = 0;
  for (const e of esperado) {
    if (!noArq.has(e.op)) { faltando += 1; falha(`8 sem rota no simulado e fora do arquivo: ${e.op} (dono ${e.dono}); regere com --gerar-so-servidor`); } else if (noArq.get(e.op) !== e.dono) { ruins += 1; falha(`8 dono errado: ${e.op} diz ${noArq.get(e.op)}, é ${e.dono}`); }
  }
  console.log(`8. ${SO_SERVIDOR_REL}: ${ops.length} entradas, esperadas ${esperado.length} (sim tem ${simRotas.size} rotas); ${faltando} faltando, ${ruins} a mais ou erradas`);
}

console.log(falhas === 0 ? 'OK esquema e rotas conferem' : `${falhas} falha(s)`);
process.exit(falhas === 0 ? 0 : 1);
