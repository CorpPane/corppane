// Resolve o id de sessão de links e telas do portal (módulo lazy: 0 B na Faixa 1).
// Um `conversa_id` numérico (ex.: 105364) não é chave de sessão em `/api/v1/sessoes/{s}`
// (404 "Sessão desconhecida."). O UUID real mora em `estado.sessoes` (`s.orq.conversa_id`)
// ou em `estado.orqEstado.conversas` (id → sessao). Sem UUID conhecido devolve '' (nunca
// o número cru).

import { estado } from '../estado.js';

export function resolverIdSessao(id, sessoes = [...estado.sessoes.values()], orqEstado = estado.orqEstado) {
  const s = id !== undefined && id !== null ? String(id).trim() : '';
  if (!s || s === '0') return '';
  if (!/^\d+$/.test(s)) return s;
  if (estado.sessoes.has(s)) return s;
  const lista = Array.isArray(sessoes) ? sessoes : [];
  const ses = lista.find((x) => x && (
    (typeof x.sessao === 'string' && x.sessao.trim() === s)
    || (x.orq && x.orq.conversa_id !== undefined && x.orq.conversa_id !== null && String(x.orq.conversa_id) === s)
  ));
  const sid = ses && typeof ses.sessao === 'string' ? ses.sessao.trim() : '';
  if (sid && !/^\d+$/.test(sid)) return sid;
  const convs = orqEstado && Array.isArray(orqEstado.conversas) ? orqEstado.conversas : [];
  const conv = convs.find((c) => c && (
    String(c.id) === s || (c.conversa_id !== undefined && c.conversa_id !== null && String(c.conversa_id) === s)
  ));
  const csid = conv && typeof conv.sessao === 'string' ? conv.sessao.trim() : '';
  return csid && !/^\d+$/.test(csid) ? csid : '';
}
