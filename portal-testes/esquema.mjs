// Validador mínimo de JSON Schema (2020-12) para o subconjunto usado em
// docs/api-v1.schema.json (OpenAPI 3.1): $ref local, type (inclusive lista e
// "integer"), const, enum, properties, required, items, minimum, maximum,
// minLength, maxLength, oneOf (exatamente uma alternativa). Palavra-chave fora do subconjunto é erro, para o teste
// não passar em silêncio se o esquema crescer. Só para os testes; sem dependências.

import { readFileSync } from 'node:fs';

const ANOTACOES = new Set(['description', 'title', 'default', 'examples', '$comment']);
const SUPORTADAS = new Set(['$ref', 'type', 'const', 'enum', 'properties', 'required', 'items', 'minimum', 'maximum', 'minLength', 'maxLength', 'oneOf']);

export function carregarEsquema(caminho) {
  return JSON.parse(readFileSync(caminho, 'utf8'));
}

function tipoDe(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (typeof v === 'number') return Number.isInteger(v) ? 'integer' : 'number';
  return typeof v;
}

function confereTipo(t, v) {
  const real = tipoDe(v);
  if (t === real) return true;
  if (t === 'number' && real === 'integer') return true;
  return false;
}

function resolver(raiz, ref) {
  if (!ref.startsWith('#/')) throw new Error(`$ref não local: ${ref}`);
  let alvo = raiz;
  for (const parte of ref.slice(2).split('/')) {
    alvo = alvo && alvo[parte.replace(/~1/g, '/').replace(/~0/g, '~')];
  }
  if (!alvo) throw new Error(`$ref sem alvo: ${ref}`);
  return alvo;
}

/** Valida `valor` contra `esquema`; devolve a lista de erros ("caminho: motivo"). */
export function validar(raiz, esquema, valor, caminho = '$', erros = []) {
  if (esquema === true || esquema === undefined) return erros;
  if (esquema === false) {
    erros.push(`${caminho}: proibido`);
    return erros;
  }
  for (const k of Object.keys(esquema)) {
    if (!SUPORTADAS.has(k) && !ANOTACOES.has(k)) throw new Error(`palavra-chave não suportada pelo validador: ${k} (${caminho})`);
  }
  if (esquema.$ref) validar(raiz, resolver(raiz, esquema.$ref), valor, caminho, erros);
  if (esquema.oneOf !== undefined) {
    const casam = esquema.oneOf.filter((alt) => validar(raiz, alt, valor, caminho, []).length === 0).length;
    if (casam !== 1) erros.push(`${caminho}: casa ${casam} alternativas de oneOf, esperado 1`);
  }
  if (esquema.type !== undefined) {
    const tipos = Array.isArray(esquema.type) ? esquema.type : [esquema.type];
    if (!tipos.some((t) => confereTipo(t, valor))) {
      erros.push(`${caminho}: tipo ${tipoDe(valor)}, esperado ${tipos.join('|')}`);
      return erros;
    }
  }
  if ('const' in esquema && JSON.stringify(valor) !== JSON.stringify(esquema.const)) erros.push(`${caminho}: ≠ ${JSON.stringify(esquema.const)}`);
  if (Array.isArray(esquema.enum) && !esquema.enum.some((e) => JSON.stringify(e) === JSON.stringify(valor))) erros.push(`${caminho}: ${JSON.stringify(valor)} fora de ${JSON.stringify(esquema.enum)}`);
  if (typeof valor === 'number') {
    if (esquema.minimum !== undefined && valor < esquema.minimum) erros.push(`${caminho}: < ${esquema.minimum}`);
    if (esquema.maximum !== undefined && valor > esquema.maximum) erros.push(`${caminho}: > ${esquema.maximum}`);
  }
  if (typeof valor === 'string') {
    const n = [...valor].length;
    if (esquema.minLength !== undefined && n < esquema.minLength) erros.push(`${caminho}: comprimento < ${esquema.minLength}`);
    if (esquema.maxLength !== undefined && n > esquema.maxLength) erros.push(`${caminho}: comprimento > ${esquema.maxLength}`);
  }
  if (tipoDe(valor) === 'object') {
    for (const r of esquema.required || []) if (!(r in valor)) erros.push(`${caminho}: falta "${r}"`);
    for (const [k, sub] of Object.entries(esquema.properties || {})) {
      if (k in valor) validar(raiz, sub, valor[k], `${caminho}.${k}`, erros);
    }
  }
  if (Array.isArray(valor) && esquema.items !== undefined) {
    valor.forEach((x, i) => validar(raiz, esquema.items, x, `${caminho}[${i}]`, erros));
  }
  return erros;
}

/** Converte `/api/v1/nos/{no}/estado` em RegExp de caminho concreto. */
function padraoDe(modelo) {
  return new RegExp(`^${modelo.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\\?\{[^}]+\\?\}/g, '[^/]+')}$`);
}

/**
 * Acha a operação de `paths` para (método, caminho concreto). Caminhos fixos
 * vencem os com parâmetro (ex.: `/fila/soltar` antes de `/fila/{item}`).
 */
export function operacao(raiz, metodo, caminhoConcreto) {
  const sem = caminhoConcreto.split('?')[0];
  const candidatos = Object.keys(raiz.paths)
    .filter((p) => padraoDe(p).test(sem))
    .sort((a, b) => (a.match(/\{/g) || []).length - (b.match(/\{/g) || []).length);
  for (const p of candidatos) {
    const op = raiz.paths[p][metodo.toLowerCase()];
    if (op) return { modelo: p, op };
  }
  return null;
}

/**
 * Valida uma resposta JSON real contra `paths[modelo][metodo].responses[status]`.
 * Devolve { modelo, erros }. Status ausente no esquema também é erro.
 */
export function validarResposta(raiz, metodo, caminhoConcreto, status, corpo) {
  const achada = operacao(raiz, metodo, caminhoConcreto);
  if (!achada) return { modelo: null, erros: [`${metodo} ${caminhoConcreto}: rota fora do esquema`] };
  const resp = achada.op.responses && achada.op.responses[String(status)];
  if (!resp) return { modelo: achada.modelo, erros: [`${metodo} ${achada.modelo}: status ${status} não previsto`] };
  const sch = resp.content && resp.content['application/json'] && resp.content['application/json'].schema;
  if (!sch) return { modelo: achada.modelo, erros: [`${metodo} ${achada.modelo} ${status}: sem esquema JSON`] };
  return { modelo: achada.modelo, erros: validar(raiz, sch, corpo, `${metodo} ${achada.modelo} ${status}`) };
}
