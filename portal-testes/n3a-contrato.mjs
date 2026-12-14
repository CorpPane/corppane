// Contrato das rotas que o simulado N3-A serve (M1-WIRE-2a/2b): lê docs/api-v1.schema.json e confere
// corpo de mutação e resposta contra ele. Validador próprio porque o do esquema.mjs (compartilhado) não
// cobre additionalProperties, oneOf nem pattern, que estas rotas usam. Só para testes; sem dependências.

import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const AQUI = dirname(fileURLToPath(import.meta.url));
export const ESQUEMA = JSON.parse(readFileSync(join(AQUI, '..', 'docs', 'api-v1.schema.json'), 'utf8'));

/** Rotas da fatia N3-A × WIRE-2 (modelo do esquema). */
export const ROTAS_WIRE2 = [
  ['GET', '/api/v1/push/vapid'],
  ['POST', '/api/v1/push/inscricoes'],
  ['DELETE', '/api/v1/push/inscricoes/{id}'],
  ['GET', '/api/v1/push/preferencias'],
  ['PUT', '/api/v1/push/preferencias'],
  ['POST', '/api/v1/leituras'],
  ['GET', '/api/v1/sincronizar/delta'],
  ['POST', '/api/v1/uploads'],
  ['HEAD', '/api/v1/uploads/{id}'],
  ['PATCH', '/api/v1/uploads/{id}'],
  ['DELETE', '/api/v1/uploads/{id}'],
  ['POST', '/api/v1/uploads/{id}/concluir'],
  ['GET', '/api/v1/midias/{id}'],
  ['HEAD', '/api/v1/midias/{id}'],
];

const ANOTACOES = new Set(['description', 'title', 'default', 'examples', '$comment', 'format']);
const SUPORTADAS = new Set(['$ref', 'type', 'const', 'enum', 'properties', 'required', 'items', 'minimum', 'maximum',
  'minLength', 'maxLength', 'pattern', 'additionalProperties', 'oneOf', 'anyOf']);

const tipoDe = (v) => (v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v === 'number' ? (Number.isInteger(v) ? 'integer' : 'number') : typeof v);

function resolver(ref) {
  let alvo = ESQUEMA;
  for (const p of ref.slice(2).split('/')) alvo = alvo && alvo[p];
  if (!alvo) throw new Error(`$ref sem alvo: ${ref}`);
  return alvo;
}

/** Lista de erros ("caminho: motivo"); vazia = válido. Palavra-chave desconhecida é erro do teste. */
export function validar(esq, v, c = '$', erros = []) {
  if (esq === true || esq === undefined || esq === null) return erros;
  if (esq === false) {
    erros.push(`${c}: proibido`);
    return erros;
  }
  for (const k of Object.keys(esq)) if (!SUPORTADAS.has(k) && !ANOTACOES.has(k)) throw new Error(`palavra-chave não suportada: ${k} (${c})`);
  if (esq.$ref) validar(resolver(esq.$ref), v, c, erros);
  if (esq.type !== undefined) {
    const tipos = Array.isArray(esq.type) ? esq.type : [esq.type];
    const real = tipoDe(v);
    if (!tipos.some((t) => t === real || (t === 'number' && real === 'integer'))) {
      erros.push(`${c}: tipo ${real}, esperado ${tipos.join('|')}`);
      return erros;
    }
  }
  if ('const' in esq && JSON.stringify(v) !== JSON.stringify(esq.const)) erros.push(`${c}: ≠ ${JSON.stringify(esq.const)}`);
  if (Array.isArray(esq.enum) && !esq.enum.some((e) => JSON.stringify(e) === JSON.stringify(v))) erros.push(`${c}: ${JSON.stringify(v)} fora de ${JSON.stringify(esq.enum)}`);
  if (typeof v === 'number') {
    if (esq.minimum !== undefined && v < esq.minimum) erros.push(`${c}: < ${esq.minimum}`);
    if (esq.maximum !== undefined && v > esq.maximum) erros.push(`${c}: > ${esq.maximum}`);
  }
  if (typeof v === 'string') {
    const n = [...v].length;
    if (esq.minLength !== undefined && n < esq.minLength) erros.push(`${c}: comprimento < ${esq.minLength}`);
    if (esq.maxLength !== undefined && n > esq.maxLength) erros.push(`${c}: comprimento > ${esq.maxLength}`);
    if (esq.pattern !== undefined && !new RegExp(esq.pattern, 'u').test(v)) erros.push(`${c}: não casa ${esq.pattern}`);
  }
  if (Array.isArray(esq.oneOf) || Array.isArray(esq.anyOf)) {
    const ops = esq.oneOf || esq.anyOf;
    const ok = ops.filter((o) => validar(o, v, c, []).length === 0).length;
    if (esq.oneOf ? ok !== 1 : ok < 1) erros.push(`${c}: ${esq.oneOf ? 'oneOf' : 'anyOf'} com ${ok} opções válidas`);
  }
  if (tipoDe(v) === 'object') {
    for (const r of esq.required || []) if (!(r in v)) erros.push(`${c}: falta "${r}"`);
    const props = esq.properties || {};
    for (const [k, sub] of Object.entries(props)) if (k in v) validar(sub, v[k], `${c}.${k}`, erros);
    if (esq.additionalProperties !== undefined && esq.additionalProperties !== true) {
      for (const k of Object.keys(v)) {
        if (k in props) continue;
        if (esq.additionalProperties === false) erros.push(`${c}: campo a mais "${k}"`);
        else validar(esq.additionalProperties, v[k], `${c}.${k}`, erros);
      }
    }
  }
  if (Array.isArray(v) && esq.items !== undefined) v.forEach((x, i) => validar(esq.items, x, `${c}[${i}]`, erros));
  return erros;
}

function opDe(metodo, modelo) {
  const op = ESQUEMA.paths[modelo] && ESQUEMA.paths[modelo][metodo.toLowerCase()];
  if (!op) throw new Error(`${metodo} ${modelo}: fora do esquema`);
  return op;
}

/** Erros do corpo de uma mutação contra requestBody (rota sem corpo no esquema: corpo tem de vir vazio). */
export function conferirCorpo(metodo, modelo, corpo) {
  const op = opDe(metodo, modelo);
  const sch = op.requestBody && op.requestBody.content && op.requestBody.content['application/json'] && op.requestBody.content['application/json'].schema;
  if (!sch) return [];
  if (corpo === undefined || corpo === null) return op.requestBody.required ? ['$: corpo obrigatório'] : [];
  return validar(sch, corpo);
}

/** Cabeçalhos obrigatórios da operação (header com required: true), em minúsculas. */
export function cabecalhosObrigatorios(metodo, modelo) {
  return (opDe(metodo, modelo).parameters || []).filter((p) => p.in === 'header' && p.required).map((p) => p.name.toLowerCase());
}

/** Erros de uma resposta: status previsto e, se JSON, o corpo contra o esquema da resposta. */
export function conferirResposta(metodo, modelo, status, corpo) {
  const op = opDe(metodo, modelo);
  const r = op.responses && op.responses[String(status)];
  if (!r) return [`${metodo} ${modelo}: status ${status} não previsto`];
  const sch = r.content && r.content['application/json'] && r.content['application/json'].schema;
  if (!sch || corpo === null || corpo === undefined) return [];
  return validar(sch, corpo, `${metodo} ${modelo} ${status}`);
}
