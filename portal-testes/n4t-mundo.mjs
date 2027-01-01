// Mundo N4 de teste (TW-34..TW-40, TW-58..TW-61): as rotas /api/v1/* das telas N4 que o
// servidor simulado ainda não tem. Função pura `responderN4(pedido)` → { status, json } ou
// { status, sse } (texto de event-stream), usada pelo Playwright em page.route e pelos testes
// de unidade. Respeita a matriz de papéis do caderno: so_apps e serviço levam 403 em rede e
// agentes; membro só lê rede/estado, uso e ao-vivo; o resto de administrador é 403 para membro.
// Nada aqui é rota real do servidor: a lista das rotas que faltam está em ROTAS-FALTANDO-N4T.md.

import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const agora = () => Math.floor(Date.now() / 1000);

// ------------------------------------------------------------------------------- contrato
// O contrato é o docs/api-v1.schema.json (o mesmo que validar-esquema confere contra o Rust).
// Mutação em caminho que o esquema conhece tem de usar um método e um corpo que ele aceita;
// mutação num caminho que só existe como prefixo de rotas do esquema (ex.: `POST
// /config/conta/dois-passos`, quando o esquema tem `/dois-passos/iniciar`) é divergência.
// Caminho fora do esquema por inteiro (rota que ainda falta no Rust, ROTAS-FALTANDO-N4T.md) passa.
const ESQUEMA = JSON.parse(readFileSync(new URL('../docs/api-v1.schema.json', import.meta.url), 'utf8'));
const MUTACOES = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const ROTAS_ESQUEMA = Object.entries(ESQUEMA.paths || {}).map(([modelo, ops]) => ({
  modelo,
  rx: new RegExp(`^${modelo.split('/').map((seg) => (/^\{[^}]+\}$/.test(seg) ? '[^/]+' : seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('/')}$`),
  params: (modelo.match(/\{/g) || []).length,
  ops,
})).sort((a, b) => a.params - b.params);

function tipoJson(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (Number.isInteger(v)) return 'integer';
  return typeof v;
}

/** `$ref` local (#/components/...) do esquema. */
function resolver(esq) {
  let e = esq;
  for (let i = 0; e && typeof e === 'object' && typeof e.$ref === 'string' && i < 8; i++) {
    e = e.$ref.replace(/^#\//, '').split('/').reduce((o, k) => (o ? o[k] : undefined), ESQUEMA);
  }
  return e;
}

/**
 * Confere um valor contra o pedaço do esquema: tipo (com `null` só onde o tipo o admite), const, enum,
 * tamanho e padrão de texto, minimum/maximum (: pega limites como prioridade 0..9999 e
 * sessoes_acordadas_max 1..200|null), itens de lista e objetos aninhados com additionalProperties false.
 */
function confereValor(esqCru, v) {
  const esq = resolver(esqCru);
  if (!esq || typeof esq !== 'object') return null;
  if (Array.isArray(esq.oneOf) || Array.isArray(esq.anyOf)) {
    const ops = esq.oneOf || esq.anyOf;
    const erros = ops.map((o) => confereValor(o, v));
    if (!erros.includes(null)) return `nenhuma opção de ${esq.oneOf ? 'oneOf' : 'anyOf'} (${erros.join('; ')})`;
  }
  const tipos = esq.type === undefined ? null : [].concat(esq.type);
  const t = tipoJson(v);
  if (tipos && !tipos.includes(t) && !(t === 'integer' && tipos.includes('number'))) return `tipo ${t}, esperado ${tipos.join('|')}`;
  if (v === null) return tipos || esq.oneOf || esq.anyOf || (Array.isArray(esq.enum) && esq.enum.includes(null)) ? null : 'null fora do esquema';
  if (esq.const !== undefined && v !== esq.const) return 'const';
  if (Array.isArray(esq.enum) && !esq.enum.includes(v)) return 'enum';
  if (t === 'string') {
    if (esq.minLength !== undefined && v.length < esq.minLength) return `minLength ${esq.minLength}`;
    if (esq.maxLength !== undefined && v.length > esq.maxLength) return `maxLength ${esq.maxLength}`;
    if (esq.pattern && !new RegExp(esq.pattern).test(v)) return 'pattern';
  }
  if (t === 'integer' || t === 'number') {
    if (esq.minimum !== undefined && v < esq.minimum) return `minimum ${esq.minimum}`;
    if (esq.maximum !== undefined && v > esq.maximum) return `maximum ${esq.maximum}`;
    if (typeof esq.exclusiveMinimum === 'number' && v <= esq.exclusiveMinimum) return `exclusiveMinimum ${esq.exclusiveMinimum}`;
    if (typeof esq.exclusiveMaximum === 'number' && v >= esq.exclusiveMaximum) return `exclusiveMaximum ${esq.exclusiveMaximum}`;
  }
  if (t === 'array') {
    if (esq.minItems !== undefined && v.length < esq.minItems) return `minItems ${esq.minItems}`;
    if (esq.maxItems !== undefined && v.length > esq.maxItems) return `maxItems ${esq.maxItems}`;
    for (let i = 0; i < v.length; i++) { const e = confereValor(esq.items, v[i]); if (e) return `[${i}] ${e}`; }
  }
  if (t === 'object' && esq.properties) {
    const props = esq.properties;
    if (esq.additionalProperties === false) { const sobra = Object.keys(v).filter((k) => !(k in props)); if (sobra.length) return `campo fora do esquema: ${sobra.join(', ')}`; }
    for (const k of esq.required || []) if (!(k in v)) return `falta ${k}`;
    for (const [k, x] of Object.entries(v)) { if (x === undefined) continue; const e = confereValor(props[k], x); if (e) return `${k}: ${e}`; }
  }
  return null;
}

/**
 * Divergências que já existiam fora das 6 rotas da e ficam para decisão (ROTAS §1, "Fora do
 * esquema, já conhecidas"): o mundo as anota em `divergenciasConhecidas` e atende assim mesmo.
 * Qualquer outra vira `divergencias` e reprova o Playwright N4.
 */
// Vazia desde a main f7c8b49: o esquema passou a declarar desafio_id no PATCH de pessoa e a
// camada "ambas"; o pareamento foi corrigido na tela. O mecanismo fica para a próxima.
export const FORA_DO_ESQUEMA_CONHECIDO = [];

/**
 * Rotas que o portal chamava sem existirem no esquema nem no Rust e que a tela deixou de chamar
 * (rodada final G: no E2E contra a pilha real davam 404 no console). O mundo responde como o Rust
 * (404 `recurso.nao_encontrado`) e anota a chamada em `divergencias`, que reprova o Playwright:
 * se alguma tela voltar a chamá-las, o defeito aparece aqui em vez de ficar escondido.
 * Ficam em ROTAS-FALTANDO-N4T.md §3 como rotas que faltam.
 */
// Os pedidos de conector saíram daqui (Leo): c7_conectores.rs (A1) atende GET e responder.
export const FORA_DO_CONTRATO_SEM_TELA = [
  /^\/api\/v1\/conexoes\/navegadores\/pedidos(\/[^/]+\/dispensar)?$/,
];

/**
 *  N13: rotas que a tela chamava e o Rust não tem (c7_conectores.rs ROTAS só lista, permissões e
 * remove conector; integrações só têm GET). O botão fica desligado; se algo ainda chamar, 404 e divergência.
 */
export const ROTAS_SEM_SERVIDOR = [
  { metodo: 'POST', rx: /^\/api\/v1\/conexoes\/conectores$/ },
  { metodo: 'POST', rx: /^\/api\/v1\/conexoes\/conectores\/[^/]+\/testar$/ },
  { metodo: 'POST', rx: /^\/api\/v1\/conexoes\/integracoes$/ },
  { metodo: 'PATCH', rx: /^\/api\/v1\/conexoes\/integracoes\/[^/]+$/ },
  { metodo: 'POST', rx: /^\/api\/v1\/conexoes\/integracoes\/[^/]+\/reconectar$/ },
  { metodo: 'DELETE', rx: /^\/api\/v1\/conexoes\/integracoes\/[^/]+$/ },
];

/** null se o pedido cabe no esquema; senão { motivo, modelo? }. */
export function conferirEsquema(metodo, caminho, corpo) {
  if (!MUTACOES.has(metodo)) return null;
  const rota = ROTAS_ESQUEMA.find((r) => r.rx.test(caminho));
  if (!rota) {
    const segs = caminho.split('/');
    const prefixo = ROTAS_ESQUEMA.find((r) => {
      const ms = r.modelo.split('/');
      return ms.length > segs.length && segs.every((seg, k) => ms[k] === seg || /^\{[^}]+\}$/.test(ms[k]));
    });
    return prefixo ? { motivo: `caminho fora do esquema (só existe como prefixo de ${prefixo.modelo})` } : null;
  }
  const op = rota.ops[metodo.toLowerCase()];
  if (!op) return { motivo: `${metodo} não existe em ${rota.modelo}`, modelo: rota.modelo };
  const esq = op.requestBody && op.requestBody.content && op.requestBody.content['application/json'] && op.requestBody.content['application/json'].schema;
  if (!esq) return null; // o esquema não descreve o corpo: nada a conferir
  const b = Object.fromEntries(Object.entries(corpo || {}).filter(([, v]) => v !== undefined));
  const props = esq.properties || {};
  if (esq.additionalProperties === false) {
    const sobra = Object.keys(b).filter((k) => !(k in props));
    if (sobra.length) return { motivo: `campo fora do esquema: ${sobra.join(', ')}`, modelo: rota.modelo };
  }
  for (const k of esq.required || []) if (!(k in b)) return { motivo: `falta ${k}`, modelo: rota.modelo };
  for (const [k, v] of Object.entries(b)) {
    const erroCampo = confereValor(props[k], v);
    if (erroCampo) return { motivo: `${k}: ${erroCampo}`, modelo: rota.modelo };
  }
  return null;
}
/**
 * Confere a RESPOSTA do mundo contra o esquema (status declarado e corpo, com o mesmo `confereValor`):
 * null se cabe; senão o motivo. `ok` (envelope S-44) não entra na conferência.
 */
export function conferirResposta(metodo, caminho, status, json) {
  const rota = ROTAS_ESQUEMA.find((r) => r.rx.test(caminho));
  const op = rota && rota.ops[metodo.toLowerCase()];
  if (!op) return `${metodo} ${caminho} fora do esquema`;
  const r = op.responses && op.responses[String(status)];
  if (!r) return `status ${status} não declarado em ${rota.modelo}`;
  const esq = r.content && r.content['application/json'] && r.content['application/json'].schema;
  if (!esq) return null;
  const { ok: _ok, ...corpo } = json || {};
  return confereValor(esq, status >= 400 ? json : corpo);
}
const iso = (s) => new Date(s * 1000).toISOString();

export const PERFIS = {
  admin: { pessoa: 'ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' },
  membro: { pessoa: 'bia', papel: 'usuario', tipo_ator: 'pessoa', escopo_acesso: 'completo' },
  so_apps: { pessoa: 'caio', papel: 'usuario', tipo_ator: 'pessoa', escopo_acesso: 'so_apps' },
  servico: { pessoa: 'svc', papel: 'administrador', tipo_ator: 'servico', escopo_acesso: 'completo' },
};

/** Envelope S-44 (`Erro` do esquema): `pode_repetir` é obrigatório; 429 e 5xx podem repetir. */
function erro(status, codigo, mensagem, detalhes) {
  return { status, json: { ok: false, erro: { codigo, mensagem, pode_repetir: status === 429 || status >= 500, detalhes } } };
}
/**
 * `EntradaLimiteItem` (deny_unknown_fields, sem `desafio_id`) e `validar_limite_item`
 * (regras/src/c11/banda_e_contagem.rs) na ordem do Rust: o serde recusa com 400 `pedido.invalido`;
 * teto de 64 e classe interativo dão 409; o resto, 400 `rede.entrada_invalida`. null = cabe.
 */
function validarLimite(b, total) {
  const conhecidas = ['alvo_tipo', 'alvo_ref', 'classe', 'teto_saida_kbit', 'teto_entrada_kbit', 'cota_mensal_bytes', 'cota_acao', 'cota_limitar_kbit'];
  const serde = (m) => erro(400, 'pedido.invalido', `JSON inválido: ${m}`);
  const entrada = (m) => erro(400, 'rede.entrada_invalida', m);
  for (const k of Object.keys(b)) if (!conhecidas.includes(k)) return serde(`unknown field \`${k}\``);
  if (!['app', 'publicado', 'conteiner', 'unidade', 'pessoa', 'porta_local'].includes(b.alvo_tipo)) return serde('alvo_tipo');
  if (typeof b.alvo_ref !== 'string') return serde('alvo_ref');
  if (!['interativo', 'servicos', 'agentes', 'outros', 'pesado'].includes(b.classe)) return serde('classe');
  const u64 = (v) => v === null || v === undefined || (Number.isInteger(v) && v >= 0);
  if (!['teto_saida_kbit', 'teto_entrada_kbit', 'cota_mensal_bytes', 'cota_limitar_kbit'].every((k) => u64(b[k]))) return serde('número');
  if (b.cota_acao !== undefined && !['avisar', 'limitar'].includes(b.cota_acao)) return serde('cota_acao');
  if (total >= 64) return erro(409, 'rede.limites_maximo', 'Teto de 64 itens em rede_limites atingido.');
  if (b.classe === 'interativo') return erro(409, 'rede.item_interativo', 'A classe interativo não aceita itens de limite.');
  if (!/^[a-zA-Z0-9@._:-]{1,128}$/.test(b.alvo_ref)) return entrada('alvo_ref inválido (1..=128 caracteres [a-zA-Z0-9@._:-]).');
  const kbit = (v) => v === null || v === undefined || (v >= 256 && v <= 100000000);
  if (!kbit(b.teto_saida_kbit) || !kbit(b.teto_entrada_kbit) || !kbit(b.cota_limitar_kbit)) return entrada('Teto fora de 256 a 100.000.000 kbit/s.');
  if (b.cota_mensal_bytes !== null && b.cota_mensal_bytes !== undefined && b.cota_mensal_bytes < 104857600) return entrada('cota_mensal_bytes do item deve ser >= 100 MiB.');
  if (b.cota_acao === 'limitar' && (b.cota_mensal_bytes == null || b.cota_limitar_kbit == null)) return entrada('cota_acao = limitar exige cota_mensal_bytes e cota_limitar_kbit.');
  return null;
}
/** Id de `util::novo_id` (prefixo + 16 caracteres base64url), que o `id_valido` do c11 aceita (8..=64). */
const idRede = (prefixo, n) => `${prefixo}-${String(n).padStart(16, '0')}`;
const ID_REDE_VALIDO = /^[A-Za-z0-9_-]{8,64}$/;
const ok = (json, status = 200) => ({ status, json: { ok: true, ...json } });
/** `config_hash_sha256` do publicado (64 hex), muda a cada configuração gravada. */
const txtNome = (v) => String(v || '');
/** etag_membros (A4, `etag_membros_area`): hash do conteúdo da lista `{pessoa, papel_area}`, sem ordem. */
const etagMembros = (membros) => createHash('sha256').update((membros || []).map((m) => `${String(m.pessoa).toLowerCase()}:${m.papel_area}`).sort().join('\n')).digest('hex').slice(0, 32);
const hashConfig = (slug, vis, n) => createHash('sha256').update(`${slug}|${vis}|${n}`).digest('hex');

// Publicados (c4_apps.rs): campos de `publicado_json`; o que começa com `_` é estado interno do mundo
// (aprovação PUB-15 e se há senha), que o Rust nunca manda.
const CAMPOS_PUB = ['slug', 'titulo', 'descricao', 'modo', 'area_id', 'origem_rel', 'arquivos_permitidos', 'visibilidade', 'visibilidade_exibida',
  'estado', 'pendente_liberacao', 'config_hash_sha256', 'origem_alterada', 'dominio_proprio', 'dominio_tls_estado', 'permitir_indexacao',
  'permitir_embed_midia', 'acessos_total', 'ultimo_acesso_em', 'erro_sanitizado', 'criado_por', 'criado_em', 'atualizado_em', 'etag'];
export const pubJson = (p) => Object.fromEntries(CAMPOS_PUB.map((k) => [k, p[k] === undefined ? null : p[k]]));
/** pendente_liberacao (c4_apps.rs): exposição externa (não `time` ou com domínio) sem aprovação do hash atual. */
function recalcPub(p) {
  p.visibilidade_exibida = p.visibilidade === 'time' ? 'equipe' : p.visibilidade;
  p.pendente_liberacao = (p.visibilidade !== 'time' || !!p.dominio_proprio) && p._aprov !== p.config_hash_sha256;
  return p;
}
function novoPub({ slug, titulo, descricao = '', modo = 'aovivo', area_id, origem_rel, visibilidade = 'time', criado_por, etag, n = 0, ...resto }) {
  const agoraIso = new Date().toISOString();
  return recalcPub({
    slug, titulo, descricao, modo, area_id, origem_rel, arquivos_permitidos: [], visibilidade, estado: 'ativo',
    config_hash_sha256: hashConfig(slug, `${visibilidade}|null|0`, n), origem_alterada: false, dominio_proprio: null, dominio_tls_estado: 'nenhum',
    permitir_indexacao: false, permitir_embed_midia: false, acessos_total: 0, ultimo_acesso_em: null, erro_sanitizado: null,
    criado_por, criado_em: agoraIso, atualizado_em: agoraIso, etag, _aprov: null, _senha: false, ...resto,
  });
}
/** slug_valido (c4_apps.rs). */
const slugPubValido = (s) => /^[a-z0-9-]{1,32}$/.test(s) && !s.startsWith('-') && !s.endsWith('-');
/** derivar_senha (c4_apps.rs): 8..256 caracteres, sem controle. */
const senhaPubValida = (s) => typeof s === 'string' && [...s].length >= 8 && [...s].length <= 256 && !/\p{Cc}/u.test(s);

/**
 * Campos EXATOS do alvo de cada ação das contas de agente (Z14,; agentes_rotas*.rs). Copiado
 * da tabela da e do ROTAS §1; `opcionais` só entram se vieram no corpo.
 */
export const CAMPOS_ALVO_AG = {
  'agente_conta.criar': { campos: ['provedor', 'tipo', 'escopo_conta', 'no_id'], opcionais: ['cobranca_aviso_versao', 'risco_aviso_versao'] },
  'agente_conta.editar': { campos: ['conta_id'], opcionais: ['apelido', 'pausada', 'prioridade', 'sessoes_acordadas_max'] },
  'agente_conta.remover': { campos: ['conta_id'] },
  'agente_conta.chave': { campos: ['conta_id', 'cobranca_aviso_versao'] },
  'agente_conta.acessos': { campos: ['conta_id', 'quem_usa', 'acessos'] },
  'agente_conta.reautenticar': { campos: ['conta_id', 'no_id'] },
  'agente_conta.materializar': { campos: ['conta_id', 'no_id'] },
  'agente_login.assumir': { campos: ['login_id'] },
  'agente_conta.verificacao': { campos: ['conta_id'], opcionais: ['no_id'] },
  'agente_conta.importar': { campos: ['provedor', 'escopo_conta', 'no_id', 'caminho', 'risco_aviso_versao'] },
  'agente_conta.adotar': { campos: ['provedor', 'escopo_conta', 'no_id', 'perfil', 'risco_aviso_versao'] },
  'agente_conta.residuo_resolver': { campos: ['conta_id', 'no_id'] },
  'agente_conta.provedor_provar': { campos: ['provedor', 'no_id'] },
  'agente_conta.provedor_liberar': { campos: ['provedor', 'no_id'] },
  'agente_conta.regras': { campos: ['regras'] },
};
const AVISOS = { cobranca: 'cob-v2', risco_time: 'risco-v1', troca_automatica: 'troca-v1' };
const PERFIL_LOCAL = { no_id: 'no-estacao', agente: 'claude', perfil: 'perfil-antigo' };
/** JSON com chaves ordenadas, como o json_canonico do servidor (agentes_contas.rs). */
function canonico(v) {
  if (Array.isArray(v)) return `[${v.map(canonico).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonico(v[k])}`).join(',')}}`;
  return JSON.stringify(v === undefined ? null : v);
}

/** ChaveMetadados (c5/repositorio.rs), na ordem e com os padrões do servidor. */
export function chaveMeta(x) {
  const c = { id: x.id, nome: x.nome, escopo: x.escopo, dono_ou_app_id: x.dono_ou_app_id || '_', cofre_id: x.cofre_id, tipo_valor: x.tipo_valor || 'secreto_local', sufixo_mascarado: x.sufixo_mascarado, servico: x.servico || '', finalidade: x.finalidade || '' };
  if (x.expira_em != null) c.expira_em = x.expira_em;
  if (x.tipo) c.tipo = x.tipo;
  if (x.uso) c.uso = x.uso;
  if (Array.isArray(x.alvos)) c.alvos = x.alvos;
  if (Array.isArray(x.campos) && x.campos.length) c.campos = x.campos;
  return { ...c, criado_por: x.criado_por || 'leo', criado_em: x.criado_em, rotacionado_em: x.rotacionado_em, etag: x.etag };
}

/** CofreMetadados (c5/repositorio.rs); `lista_acesso` só sai para administrador no servidor. */
export function cofreMeta(x) {
  const v = { id: x.id, nome: x.nome, provedor: x.provedor || 'local_hkdf', escopo: x.escopo };
  if (x.dono_pessoa) v.dono_pessoa = x.dono_pessoa;
  return { ...v, prioridade: x.prioridade || 0, estado: x.estado || 'ativo', cofres_visiveis: [], etag: x.etag || `v${x.id}`, criado_em: x.criado_em, atualizado_em: x.criado_em };
}

export class MundoN4 {
  constructor({ credencialId = 'cred-teste', rpId = 'localhost' } = {}) {
    this.perfil = 'admin';
    this.credencialId = credencialId;
    this.rpId = rpId;
    this.log = []; // { metodo, caminho, corpo, status }
    this.desafios = new Map();
    this.divergencias = [];
    this.divergenciasConhecidas = [];
    this.seq = 1;
    this.resetar();
  }

  resetar() {
    const t = agora();
    // Flag da instalação `cadernos.c3_pessoas.nivel3_por_aparelho` (WIRE-1b-a): nasce desligada.
    this.nivel3PorAparelho = false;
    // Pareamentos (M1-WIRE-1b-b1, main a95fd11): no máximo 4 pendentes por pessoa (429
    // pareamento_pendentes_demais); SAS "0000" diverge (409 sas_divergente) e a terceira queima (409
    // pareamento_queimado). `queimarPareamentos()` simula as 15 falhas em 15 min da conta.
    this.pareamentos = new Map();
    this.aparelhoAindaNaoLeu = false;
    this.alteracao = null;
    this.rede = {
      config: {
        gestor_detectado: 'ufw',
        politica_padrao: 'negar entrada',
        prazo_reversao_s: 90,
        gestao_firewall: 'ufw',
        porta_emergencia: 2222,
        emergencia_origens: ['qualquer'],
        contagem_ligada: true,
        intervalo_coleta_s: 15,
        interface_wan: '',
        pico_piso_kbit: 10000,
        escudo_l4: 'observar',
        escudo_l4_novas_por_min: 120,
        escudo_l7: 'desligado',
        escudo_l7_por_min: 300,
        escudo_l7_por_hora: 3000,
        cota_mensal_bytes: null,
        cota_direcao: 'soma',
        cota_dia_inicio: 1,
        cota_fuso: 'UTC',
        cota_acao: 'avisar',
        cota_limitar_kbit: 1024,
        politica_versao: 3,
        etag: 'r1',
      },
      portas: [{ id: 'p1', acao: 'abrir', proto: 'tcp', porta_inicio: 443, origens: ['qualquer'], comentario: 'web' }],
      deFora: ['-A DOCKER -p tcp --dport 5432 -j ACCEPT'],
      bloqueios: [{ id: 'b1', cidr: '203.0.113.7/32', camada: 'ambas', origem: 'manual', motivo: 'varredura', expira_em: t + 86400 }],
      protegidos: [{ id: 'prt_00000001', cidr: '198.51.100.0/24', motivo: 'escritório' }],
      classes: [['interativo', 30, 100], ['servicos', 25, 100], ['agentes', 20, 80], ['outros', 15, 60], ['pesado', 10, 40]].map(([classe, g, tt]) => ({ classe, garantia_pct: g, teto_pct: tt })),
      // LinhaLimiteBanda (regras/src/c11/repositorio.rs): sem etag; id de util::novo_id("lim").
      limites: [{ id: idRede('lim', 1), alvo_tipo: 'app', alvo_ref: 'achados', classe: 'servicos', teto_saida_kbit: 20000, teto_entrada_kbit: null, cota_mensal_bytes: 50 * 1024 ** 3, cota_acao: 'avisar', cota_limitar_kbit: null, criado_por: 'ana', criado_em: t - 86400, atualizado_em: t - 86400 }],
      // Sessão viva vinda deste IP: bloqueio que o cobre pede confirmar_derrubar (C11-21.5).
      sessoes: [{ ip: '192.0.2.66', pessoa: 'bia' }],
      // borda.rs: uma linha de borda_config; o diagnóstico do mundo é fixo.
      borda: { tipo: 'nenhuma', host: null, conta: null, zona: null, nome_tunel: null, origem: null, app_access: null, versao: 0, atualizado_em: 0, atualizado_por: null },
    };
    this.contas = [
      { conta_id: 'ct_pessoal1', escopo_conta: 'pessoal', provedor: 'claude', tipo: 'login_assinatura', apelido: 'Minha Max', identificacao: 'ana@exemplo.com', identificacao_mascarada: 'a***@e***.com', plano_rotulo: 'max', estado_conta: 'ativa', pausada: false, padrao: true, prioridade: 100, perfis: [{ no_id: 'no-estacao', estado_local: 'pronto' }], pode: { usar: true, manter: true, renomear: true, pausar: true, reautenticar: true, remover: true, tornar_padrao: true }, etag: 'e1' },
      { conta_id: 'ct_time1', escopo_conta: 'time', provedor: 'antigravity', tipo: 'login_assinatura', apelido: 'Time Antigravity', estado_conta: 'verificacao_pendente', motivo_estado: 'O fornecedor pediu verificação do aparelho.', pausada: false, padrao: false, prioridade: 50, quem_usa: 'lista', acessos: ['bia'], perfis: [{ no_id: 'no-estacao', estado_local: 'pronto' }], pode: { usar: true, manter: true, renomear: true, pausar: true, reautenticar: true, remover: true, tornar_padrao: false }, etag: 'e2' },
      { conta_id: 'ct_api1', escopo_conta: 'pessoal', provedor: 'codex', tipo: 'chave_api', apelido: 'Chave reserva', estado_conta: 'login_vencido', motivo_estado: 'A chave foi recusada.', pausada: false, padrao: false, prioridade: 10, chave: { sufixo_mascarado: '••••9f2a', rotacionada_em: iso(t - 86400 * 20) }, perfis: [], pode: { usar: true, manter: true, renomear: true, pausar: true, reautenticar: true, remover: true, tornar_padrao: false }, etag: 'e3' },
    ];
    this.fila = { troca_automatica: false, retornar_a_primaria: true, esperar_no_limite: false, estrategia: 'renova_primeiro', itens: [{ conta_id: 'ct_pessoal1', posicao: 1, entra: true }, { conta_id: 'ct_time1', posicao: 2, entra: true }], etag: 'f1' };
    this.logins = new Map();
    // publicado_json (c4_apps.rs); `_aprov`/`_senha` só no mundo. O de modo porta é da Bia (C4-34: dono muda).
    this.publicados = [
      novoPub({ slug: 'proposta', titulo: 'Proposta', area_id: 'trabalho', origem_rel: 'docs/proposta', criado_por: 'ana', etag: 'p1', acessos_total: 12 }),
      novoPub({ slug: 'metabase', titulo: 'Metabase', modo: 'porta', area_id: 'trabalho', origem_rel: 'servicos/metabase', criado_por: 'bia', etag: 'p2' }),
      // porta já exposta com senha: título só pelo PATCH daria 422 (o C4 usa a visibilidade gravada).
      novoPub({ slug: 'grafana', titulo: 'Grafana', modo: 'porta', area_id: 'trabalho', origem_rel: 'servicos/metabase', visibilidade: 'senha', criado_por: 'ana', etag: 'p3', _senha: true, _aprov: hashConfig('grafana', 'senha|null|0', 0) }),
    ];
    this.criadosPub = [];
    this.nomesConta = new Map();
    this.doisPassosAtivo = true;
    this.codigosRestantes = 6;
    this.webauthnLigado = true;
    this.exige2fa = true;
    this.passkeys = [
      { id: 'passkey_0000000000000001', apelido: 'Chave principal', criado_em: t - 86400 * 30, ultimo_uso_em: t - 3600, suporta_uv: true },
    ];
    this.passkeysRegDesafios = new Map();
    // Pastas que existem nas áreas do mundo (conferir_origem_na_area), `<área>/<origem_rel>`.
    this.origensPub = new Set(['trabalho/docs/proposta', 'trabalho/docs/relatorio', 'trabalho/servicos/metabase', 'clientes/entregas/acme']);
    this.alteracoesPub = [];
    // Contas do C3 (conta_json de c3_pessoas.rs: estado ativa|suspensa) com os campos da tela.
    this.pessoas = [
      { pessoa: 'ana', nome: 'Ana', email_mascarado: 'a***@e***.com', papel: 'administrador', estado: 'ativa', escopo_acesso: 'completo', perfil: 'operador', projetos: ['trabalho'], ultimo_acesso: iso(t), dois_passos: true, etag: 'pa' },
      { pessoa: 'bia', nome: 'Bia', email_mascarado: 'b***@e***.com', papel: 'usuario', estado: 'ativa', escopo_acesso: 'completo', perfil: 'operador', projetos: ['trabalho'], ultimo_acesso: iso(t - 3600), dois_passos: false, etag: 'pb' },
    ];
    this.suspensoes = [];
    // Membros de área (c3_admin.rs), chave = id da área; GET /api/v1/areas vem do servidor simulado e ganha
    // `membros` por complementarAreas (o Rust só manda a lista para administrador).
    this.areasMembros = new Map([
      ['trabalho', { arquivada: false, membros: [{ pessoa: 'ana', papel_area: 'administrador', adicionado_em: t - 86400 * 30 }, { pessoa: 'bia', papel_area: 'operador', adicionado_em: t - 86400 * 10 }] }],
      ['clientes', { arquivada: false, membros: [{ pessoa: 'ana', papel_area: 'administrador', adicionado_em: t - 86400 * 30 }] }],
    ]);
    this.membrosGravados = [];
    this.conflitoMembrosDepoisDaProva = null; // {pessoa, papel_area} gravado por outra aba entre a prova e o commit
    this.liberacoes = 0;
    this.mudarConfigAntesDeLiberar = false; // simula outra escrita entre a leitura e a liberação (409)
    this.habilidades = [
      { id: 'hb1', nome: 'deploy', descricao: 'Procedimento de deploy', escopo: 'equipe', ligada: true, origem: 'criada', versao: '1.0', etag: 'h1' },
      { id: 'hb2', nome: 'copy', descricao: 'Copy de vendas', escopo: 'pessoal', ligada: false, origem: 'importada', versao: '0.3', etag: 'h2' },
    ];
    // ChaveMetadados (c5/repositorio.rs): sem `valor`, sem lista de agentes; tempos em segundos.
    this.chaves = [chaveMeta({ id: 'ch_4Kd8time0001', nome: 'OPENAI_KEY', escopo: 'time', dono_ou_app_id: '_', cofre_id: 'cf_7Hq2time0001', sufixo_mascarado: '••••a1b2', servico: 'openai', criado_em: t - 86400 * 60, rotacionado_em: t - 86400 * 40, expira_em: t + 86400 * 5, etag: 'c1' })];
    // CofreMetadados (listar_cofres_visiveis do C5), com id opaco.
    this.cofres = [
      cofreMeta({ id: 'cf_7Hq2time0001', nome: 'Equipe', escopo: 'time', criado_em: t - 86400 * 90 }),
      cofreMeta({ id: 'cf_9Lp4pess0002', nome: 'Pessoal', escopo: 'pessoal', dono_pessoa: 'ana', criado_em: t - 86400 * 90 }),
    ];
    // Pedidos de conector como `listar_pedidos` (c7_conectores.rs): o resumo é o do servidor,
    // `<ferramenta> em <conector_slug> · <16 hex>`; a tela devolve exatamente ele no responder.
    this.pedidosConector = [
      { pedido_id: '41', agente: 'dev', acao: 'criar_issue', conector: 'GitHub', conector_slug: 'github', parametros: { repo: 'acme/site', titulo: 'Bug no login' }, resumo: 'criar_issue em github · 9f2c4e1a7b3d5c60', leitura: false, conversa_id: 12, conversa_titulo: 'Corrigir login', criado_em: t - 120, pode_responder: true },
      { pedido_id: '42', agente: 'front-ui', acao: 'fechar_issue', conector: 'GitHub', conector_slug: 'github', parametros: { numero: 7 }, resumo: 'fechar_issue em github · 0a1b2c3d4e5f6071', leitura: false, conversa_id: null, conversa_titulo: '', criado_em: t - 60, pode_responder: true },
    ];
    this.decisoesConector = [];
    // ver_ajuda (c7_conexoes.rs): sem ref_push nem sinais_texto.
    // ver_perfil (c7_conexoes.rs :729); sessões CDP como ver_sessao (:749).
    this.perfisNav = [
      { id: 'nv1', tipo: 'persistente_funcionario', motor: 'chrome', nome: 'Navegador do dev', area_id: null, no_id: 'no-estacao', funcionario_id: 7, site_id: null, estado: 'ligado', max_abas: 8, ocioso_min: 30, abas_abertas_qtd: 2, ultimo_uso_em: t - 300, criado_em: t - 86400, atualizado_em: t - 300 },
      { id: 'nv2', tipo: 'persistente_site', motor: 'cloak', nome: 'loja.teste', area_id: null, no_id: null, funcionario_id: null, site_id: 3, estado: 'desligado', max_abas: 4, ocioso_min: 30, abas_abertas_qtd: 0, ultimo_uso_em: null, criado_em: t - 86400, atualizado_em: t - 86400 },
    ];
    this.sessoesNav = [];
    // : extensão e nuvem como c7_extensao.rs (`ver_sessao`, `ver_sessao_nuvem`, `ver_chave_nuvem`).
    this.sessoesExtensao = [
      { id: 41, slug: 'chrome-ana', nome: 'Chrome do escritório', versao: '0.3.2', navegador: 'Chrome 131', modo: 'todas', estado: 'ativo', abas_total: 3, aba_ativa_titulo: 'Painel da loja', aba_ativa_url: 'https://loja.teste/painel', ajuda_motivo: null, ajuda_conversa_id: null, ajuda_em: null, total_acoes: 12, total_erros: 1, ultimo_visto_em: (t - 20) * 1000, criado_em: (t - 86400) * 1000, atualizado_em: (t - 20) * 1000, allowlist_transfer: [], perguntar_dominio_novo: true },
      { id: 40, slug: 'chrome-ana-old', nome: 'Chrome antigo', versao: '0.2.0', navegador: 'Chrome 120', modo: 'todas', estado: 'revogado', abas_total: 0, aba_ativa_titulo: '', aba_ativa_url: '', ajuda_motivo: null, ajuda_conversa_id: null, ajuda_em: null, total_acoes: 0, total_erros: 0, ultimo_visto_em: null, criado_em: (t - 86400 * 9) * 1000, atualizado_em: (t - 86400 * 2) * 1000, allowlist_transfer: [], perguntar_dominio_novo: true },
    ];
    this.pareamentosExtensao = [];
    this.sessoesNuvem = [
      { id: 7, funcionario_id: 3, conversa_id: 12, provedor: 'browserbase', tipo: 'navegador', site: 'loja.teste', estado: 'ativa', custo: '0.12', vence_em: (t + 1800) * 1000, ajuda_motivo: '', ajuda_em: null, criado_em: (t - 600) * 1000, atualizado_em: (t - 60) * 1000, encerrada_em: null },
      { id: 5, funcionario_id: 3, conversa_id: 9, provedor: 'browser_use', tipo: 'tarefa', site: 'banco.teste', estado: 'concluida', custo: '0.40', vence_em: null, ajuda_motivo: '', ajuda_em: null, criado_em: (t - 86400) * 1000, atualizado_em: (t - 86000) * 1000, encerrada_em: (t - 86000) * 1000 },
    ];
    this.chavesNuvem = [{ id: 2, provedor: 'browserbase', apelido: 'Time', projeto: 'proj-1', concorrencia: 3, saldo: '', estado: 'ok', erro: '', pausada_ate: null, motivo_pausa: '', usos: 14, usada_em: (t - 600) * 1000, conferida_em: (t - 3600) * 1000, criado_em: (t - 86400 * 30) * 1000, atualizado_em: (t - 600) * 1000 }];
    this.ajudas = [{ id: 'aj1', origem_tipo: 'agente', perfil_id: 'nv2', no_id: 'no-estacao', conversa_id: 12, motivo: 'captcha', host_alvo: 'loja.teste', estado: 'aberta', recado: null, criado_em: t - 90, resolvido_em: null, expira_em: t + 3600 }];
    this.pedidosChave = [{ id: 'pk1', nome: 'STRIPE_SECRET', pra: 'cobranca', quem_le: '@financeiro', cofre_sugerido_id: 'cf_7Hq2time0001', nota: 'para conciliar' }];
    this.relatos = [];
    this.atualizacao = null;
  }

  // ----------------------------------------------------------------------------- matriz de papéis
  get eu() { return PERFIS[this.perfil] || PERFIS.admin; }
  ehAdmin() { return this.eu.papel === 'administrador' && this.eu.tipo_ator === 'pessoa'; }
  /** pode_ver_publicado (c4_apps.rs): administrador, quem criou ou membro ativo da área. */
  podeVerPub(p) {
    const area = this.areasMembros.get(p.area_id);
    return this.ehAdmin() || p.criado_por === this.eu.pessoa || !!(area && !area.arquivada && area.membros.some((x) => x.pessoa === this.eu.pessoa));
  }
  /** publicado_mutavel: 404 para quem não vê, 403 para quem vê mas não criou nem administra. */
  pubMutavel(slug) {
    const p = this.publicados.find((x) => x.slug === slug);
    if (!p || !this.podeVerPub(p)) return { erro: erro(404, 'recurso.nao_encontrado', 'Publicado não encontrado.') };
    if (!this.ehAdmin() && p.criado_por !== this.eu.pessoa) return { erro: erro(403, 'acesso.proibido', 'Só quem criou ou quem administra altera este publicado.') };
    return p;
  }

  barrar(caminho, metodo) {
    const eu = this.eu;
    const rede = caminho.startsWith('/api/v1/rede/') || caminho.startsWith('/api/v1/config/rede');
    if (rede) {
      if (eu.escopo_acesso === 'so_apps' || eu.tipo_ator === 'servico') return erro(403, 'rede.proibido', 'Sem acesso à rede.');
      const leituraMembro = metodo === 'GET' && /^\/api\/v1\/rede\/(estado|uso|ao-vivo)$/.test(caminho);
      if (!this.ehAdmin() && !leituraMembro) return erro(403, 'rede.so_admin', 'Só administrador.');
      return null;
    }
    if (caminho.startsWith('/api/v1/config/agentes') || caminho.startsWith('/api/v1/agentes/')) {
      if (eu.escopo_acesso === 'so_apps' || eu.tipo_ator === 'servico') return erro(403, 'conta.proibido', 'Sem acesso a contas de agentes.');
      return null;
    }
    if (eu.tipo_ator === 'servico' && metodo !== 'GET') return erro(403, 'ator.servico', 'Serviço não aprova.');
    const soAdmin = /^\/api\/v1\/config\/(pessoas|convites|instalacao|roteador|empresa|atualizacoes\/(aplicar|voltar))/.test(caminho);
    if (soAdmin && metodo !== 'GET' && !this.ehAdmin()) return erro(403, 'papel.admin', 'Só administrador.');
    if (/^\/api\/v1\/config\/(pessoas|instalacao)/.test(caminho) && metodo === 'GET' && !this.ehAdmin()) return erro(403, 'papel.admin', 'Só administrador.');
    return null;
  }

  // ----------------------------------------------------------------------------- desafios
  /**
   * C3-12 como c3_pessoas.rs devolve: { ok, desafio_id, tipo, acao_codigo, resumo_canonico, expira_em },
   * sem métodos nem opções WebAuthn (essas vêm na etapa 1 do /confirmar). O resumo é o texto
   * canônico de { acao, alvo }.
   */
  novoDesafio(tipo, corpo) {
    const b = corpo || {};
    // CorpoCriarDesafio (deny_unknown_fields): só `acao_codigo` (3..64, [a-z0-9_.-]) e `alvo` objeto.
    if (Object.keys(b).some((k) => k !== 'acao_codigo' && k !== 'alvo')) return erro(400, 'requisicao.invalida', 'Campo desconhecido no corpo do desafio.');
    const acao = typeof b.acao_codigo === 'string' ? b.acao_codigo.trim() : '';
    if (!/^[a-z0-9_.-]{3,64}$/.test(acao)) return erro(400, 'requisicao.invalida', 'acao_codigo inválido.');
    if (b.alvo !== undefined && b.alvo !== null && (typeof b.alvo !== 'object' || Array.isArray(b.alvo))) return erro(400, 'requisicao.invalida', 'alvo deve ser um objeto JSON.');
    const alvo = b.alvo || {};
    // Id opaco do tamanho dos do C3 (o esquema pede desafio_id com 32+ caracteres em várias rotas).
    const id = `ds_${String(this.seq++).padStart(32, '0')}`;
    this.desafios.set(id, { tipo, corpo, acao, alvo, expira: agora() + 120, confirmado: false, cerimonia: null });
    return ok({
      desafio_id: id,
      tipo: tipo === 'nivel3' ? 'admin_nivel3' : 'titular_reauth',
      acao_codigo: acao,
      resumo_canonico: canonico({ acao, alvo }),
      expira_em: agora() + 120,
    }, 201);
  }

  /**
   * GET …/desafios/{id} (WIRE-1b-a, main 4a3afef): o desafio com `acao_hash_sha256` e `metodos_aceitos`
   * como c3_pessoas.rs monta: passkey sempre; aparelho só com a flag da instalação; senha_totp só no
   * titular. Vencido ou desconhecido: 410 `auth.desafio_expirado`.
   */
  lerDesafio(tipo, id) {
    // `expirarProximoDesafio` vale para quem consome o desafio (o /confirmar e as rotas), não para o GET.
    const d = this.desafios.get(id);
    if (!d || d.tipo !== tipo) return erro(410, 'auth.desafio_expirado', 'O desafio venceu ou não existe.');
    const resumo = canonico({ acao: d.acao, alvo: d.alvo });
    const metodos = ['passkey'];
    if (this.nivel3PorAparelho) metodos.push('aparelho');
    if (tipo === 'titular') metodos.push('senha_totp');
    return ok({
      desafio_id: id,
      tipo: tipo === 'nivel3' ? 'admin_nivel3' : 'titular_reauth',
      acao_codigo: d.acao,
      acao_hash_sha256: createHash('sha256').update(resumo).digest('hex'),
      resumo_canonico: resumo,
      expira_em: d.expira,
      metodos_aceitos: metodos,
    });
  }

  /** POST …/desafios/{id}/confirmar no formato do Rust (CorpoConfirmar, deny_unknown_fields). */
  confirmarDesafio(tipo, id, b) {
    const d = this.desafios.get(id);
    if (!d || d.tipo !== tipo) return erro(404, 'desafio.inexistente', 'Desafio não encontrado.');
    const campos = new Set(['metodo', 'resposta_webauthn', 'senha', 'codigo_totp']);
    if (Object.keys(b).some((k) => !campos.has(k))) return erro(400, 'requisicao.invalida', 'Campo desconhecido no corpo.');
    if (b.metodo === 'passkey') {
      if (!b.resposta_webauthn) {
        const challenge = Buffer.from(`desafio-${id}-${this.seq++}`).toString('base64url');
        d.cerimonia = challenge;
        return ok({
          etapa: 'webauthn',
          desafio_id: id,
          opcoes_webauthn: {
            challenge, rpId: this.rpId, userVerification: 'required',
            allowCredentialIds: [Buffer.from(this.credencialId).toString('base64url')], timeoutMs: 60000,
          },
          expira_em: agora() + 60,
        });
      }
      const r = b.resposta_webauthn;
      const nomes = ['credentialIdB64url', 'clientDataJsonB64url', 'authenticatorDataB64url', 'signatureB64url'];
      if (typeof r !== 'object' || Object.keys(r).sort().join() !== [...nomes].sort().join() || nomes.some((k) => typeof r[k] !== 'string' || !r[k])) {
        return erro(400, 'requisicao.invalida', 'resposta_webauthn fora do formato.');
      }
      const cerimonia = d.cerimonia;
      d.cerimonia = null; // uso único
      let cliente = {};
      try { cliente = JSON.parse(Buffer.from(r.clientDataJsonB64url, 'base64url').toString('utf8')); } catch { /* recusa abaixo */ }
      if (!cerimonia || cliente.challenge !== cerimonia) return erro(403, 'auth.desafio_expirado', 'A cerimônia da Passkey venceu ou já foi usada; comece de novo.');
    } else if (b.metodo === 'senha_totp') {
      if (tipo === 'nivel3') return erro(403, 'auth.totp_proibido_nivel3', 'Senha e TOTP não confirmam Nível 3; use a Passkey.');
      if (!b.senha || !/^\d{6}$/.test(String(b.codigo_totp || ''))) return erro(400, 'requisicao.invalida', 'Mande senha e codigo_totp.');
    } else if (b.metodo === 'aparelho') {
      // Com a flag desligada o Rust recusa antes de olhar a assinatura (recusa_metodo_aparelho_desligado).
      if (!this.nivel3PorAparelho) return erro(403, 'auth.metodo_aparelho_desligado', 'A confirmação pelo aparelho está desligada nesta instalação; use a Passkey.');
      return erro(400, 'requisicao.invalida', 'O mundo N4 não assina como aparelho.');
    } else {
      return erro(400, 'requisicao.invalida', 'metodo deve ser passkey, aparelho ou senha_totp.');
    }
    d.confirmado = true;
    return ok({ confirmado: true, desafio_id: id, tipo: tipo === 'nivel3' ? 'admin_nivel3' : 'titular_reauth', acao_codigo: '', valido_ate: agora() + 120 });
  }

  /**
   * Contas de agentes pela Z14 (main b9ea013): `i2_comum::exigir_nivel3` / `exigir_titular`.
   * Sem desafio: 403 `auth.nivel3_obrigatorio` / `auth.reauth_titular_obrigatoria` com
   * `detalhes {acao, tipo}`; desafio que o servidor não conhece: `auth.desafio_expirado`; tipo, ação
   * ou alvo diferente (o alvo com EXATAMENTE os campos de `CAMPOS_ALVO_AG`): `auth.desafio_acao_divergente`.
   */
  exigirDesafioAg(corpo, acao, alvo, tipo) {
    const campos = CAMPOS_ALVO_AG[acao];
    if (!campos) throw new Error(`ação de agente sem tabela: ${acao}`);
    const chaves = Object.keys(alvo).sort();
    const opcionais = campos.opcionais || [];
    if (chaves.some((k) => !campos.campos.includes(k) && !opcionais.includes(k)) || campos.campos.some((k) => !chaves.includes(k))) {
      throw new Error(`alvo do mundo fora da tabela para ${acao}: ${chaves.join(',')}`);
    }
    const id = String(corpo && corpo.desafio_id || '');
    const rotulo = tipo === 'nivel3' ? 'admin_nivel3' : 'titular_reauth';
    const pedir = () => erro(403, tipo === 'nivel3' ? 'auth.nivel3_obrigatorio' : 'auth.reauth_titular_obrigatoria', 'Confirmação exigida.', { acao, tipo: rotulo });
    if (!id) return pedir();
    if (this.expirarProximoDesafio) { this.expirarProximoDesafio = false; this.desafios.delete(id); }
    const d = this.desafios.get(id);
    if (!d) return erro(403, 'auth.desafio_expirado', 'O desafio venceu; peça outro.');
    if (!d.confirmado) return pedir();
    const pedido = d.corpo || {};
    if (d.tipo !== tipo || pedido.acao_codigo !== acao || canonico(pedido.alvo || {}) !== canonico(alvo)) {
      this.divergencias.push({ esperado: { acao, alvo, tipo }, recebido: { tipo: d.tipo, acao: pedido.acao_codigo, alvo: pedido.alvo } });
      return erro(403, 'auth.desafio_acao_divergente', `Desafio de outra ação ou alvo (${pedido.acao_codigo} ≠ ${acao}).`);
    }
    this.desafios.delete(id); // uso único
    return null;
  }

  /**
   * `esperado` = { acao, alvo, tipo? } nas rotas que têm consumidor no Rust: o desafio tem de ter sido
   * criado com o mesmo `acao_codigo` e o mesmo alvo canônico que a rota monta (os `json!` de
   * c4_apps, c3_pessoas, c5_cofres e c11_rede), senão 403 `auth.desafio_acao_divergente`, como
   * `i2_comum::exigir_prova`. `tipo`: 'nivel3' ou 'titular'.
   */
  exigirDesafio(corpo, esperado = null) {
    const id = String(corpo && corpo.desafio_id || '');
    // S2-WIRE: desafio que o servidor não conhece (venceu, foi consumido) volta auth.desafio_expirado.
    if (id && this.expirarProximoDesafio) { this.expirarProximoDesafio = false; this.desafios.delete(id); }
    const d = this.desafios.get(id);
    if (id && !d) return erro(403, 'auth.desafio_expirado', 'O desafio venceu; peça outro.');
    if (!d || !d.confirmado) return erro(403, 'desafio.exigido', 'Confirmação forte exigida.');
    if (esperado) {
      const pedido = d.corpo || {};
      if ((esperado.tipo && d.tipo !== esperado.tipo) || pedido.acao_codigo !== esperado.acao || canonico(pedido.alvo || {}) !== canonico(esperado.alvo)) {
        this.divergencias.push({ esperado, recebido: { tipo: d.tipo, acao: pedido.acao_codigo, alvo: pedido.alvo } });
        return erro(403, 'auth.desafio_acao_divergente', `Desafio de outra ação ou alvo (${pedido.acao_codigo} ≠ ${esperado.acao}).`);
      }
    }
    return null;
  }

  /** As 15 falhas em 15 min da conta (CM-7.2): os pendentes queimam e o dono gera outro código. */
  queimarPareamentos() {
    for (const p of this.pareamentos.values()) if (p.estado === 'pendente') p.estado = 'queimado';
  }

  /** Junta `membros` (só para administrador, como `serializar_area`) à resposta de GET /api/v1/areas. */
  complementarAreas(json) {
    if (!json || !Array.isArray(json.areas)) return json;
    for (const a of json.areas) {
      if (!this.areasMembros.has(a.id)) this.areasMembros.set(a.id, { arquivada: !!a.arquivada, membros: [] });
      const reg = this.areasMembros.get(a.id);
      reg.arquivada = !!a.arquivada;
      reg.nome = a.nome || reg.nome;
      a.membros_qtd = reg.membros.length;
      if (this.ehAdmin()) { a.membros = reg.membros.map((m) => ({ ...m })); a.etag_membros = etagMembros(reg.membros); } else { delete a.membros; delete a.etag_membros; }
    }
    return json;
  }

  /**
   * `GET /api/v1/areas/{id}` (c3_admin.rs `detalhe_area`): `{ok, area{id, nome, arquivada, membros?, papel_area}}`,
   * membros só para administrador. Área desconhecida: 404 `recurso.nao_encontrado`.
   */
  detalheArea(id) {
    const reg = this.areasMembros.get(id);
    if (!reg) return erro(404, 'recurso.nao_encontrado', 'Área não encontrada.');
    const eu = reg.membros.find((m) => m.pessoa === this.eu.pessoa);
    const area = { id, nome: reg.nome || id, arquivada: reg.arquivada, membros_qtd: reg.membros.length, papel_area: eu ? eu.papel_area : null };
    if (this.ehAdmin()) { area.membros = reg.membros.map((m) => ({ ...m })); area.etag_membros = etagMembros(reg.membros); }
    return ok({ area });
  }

  // ----------------------------------------------------------------------------- roteador
  responderN4({ metodo, caminho, busca = '', corpo = {} }) {
    if (FORA_DO_CONTRATO_SEM_TELA.some((rx) => rx.test(caminho)) || ROTAS_SEM_SERVIDOR.some((x) => x.metodo === metodo && x.rx.test(caminho))) {
      this.divergencias.push({ fora_do_contrato: { metodo, caminho } });
      const r = erro(404, 'recurso.nao_encontrado', 'Rota desconhecida.');
      this.log.push({ metodo, caminho, corpo, status: r.status });
      return r;
    }
    const fora = conferirEsquema(metodo, caminho, corpo || {});
    const conhecida = fora && FORA_DO_ESQUEMA_CONHECIDO.some((k) => k.metodo === metodo && k.modelo === fora.modelo && k.motivo.test(fora.motivo));
    if (conhecida) this.divergenciasConhecidas.push({ metodo, caminho, ...fora });
    else if (fora) {
      this.divergencias.push({ esquema: { metodo, caminho, ...fora } });
      const r = erro(fora.modelo ? 400 : 404, 'requisicao.fora_do_esquema', `Fora do api-v1.schema.json: ${fora.motivo}.`);
      this.log.push({ metodo, caminho, corpo, status: r.status });
      return r;
    }
    const r = this.despachar(metodo, caminho, busca, corpo || {});
    this.log.push({ metodo, caminho, corpo, status: r ? r.status : 404 });
    return r;
  }

  despachar(metodo, c, busca, b) {
    const t = agora();
    let m;
    // Desafios (C3-12)
    if (metodo === 'POST' && c === '/api/v1/auth/nivel3/desafios') return this.novoDesafio('nivel3', b);
    if (metodo === 'POST' && c === '/api/v1/auth/titular/desafios') return this.novoDesafio('titular', b);
    if (metodo === 'GET' && (m = /^\/api\/v1\/auth\/(nivel3|titular)\/desafios\/([^/]+)$/.exec(c))) return this.lerDesafio(m[1], m[2]);
    if (metodo === 'POST' && (m = /^\/api\/v1\/auth\/(nivel3|titular)\/desafios\/([^/]+)\/confirmar$/.exec(c))) {
      return this.confirmarDesafio(m[1], m[2], b);
    }

    const barrado = this.barrar(c, metodo);
    if (barrado) return barrado;

    // ------------------------------------------------------------------- Rede (C11-38)
    if (c === '/api/v1/rede/estado') {
      return ok({
        modo_instalacao: 'base', ajudante: true, contagem_ligada: true, no_base: 'no-estacao',
        cota: { limite_bytes: 2 * 1024 ** 4, usado_bytes: 1.7 * 1024 ** 4, ciclo_inicio: iso(t - 20 * 86400), ciclo_fim: iso(t + 10 * 86400), projecao_ciclo_bytes: 2.4 * 1024 ** 4, projecao_7d_bytes: 0.4 * 1024 ** 4 },
        alteracao_aberta: this.alteracao ? { id: this.alteracao.id, tipo: this.alteracao.tipo, confirma_ate: this.alteracao.confirma_ate, exige_prova: this.alteracao.exige_prova, prova_vista: this.alteracao.prova_vista } : null,
      });
    }
    if (c === '/api/v1/rede/uso') {
      const p = new URLSearchParams(busca);
      const por = p.get('por');
      const pontos = Array.from({ length: 24 }, (_, i) => [t - (24 - i) * 3600, 1e8 + i * 3e6, 4e7 + i * 1e6]);
      const membro = !this.ehAdmin();
      const series = por === 'interface' || por === 'pessoa'
        ? [{ entidade_tipo: por, entidade_ref: membro ? 'bia' : 'eth0', pontos }]
        : membro
          ? [{ entidade_tipo: 'app', entidade_ref: 'meu-app', pontos: pontos.slice(0, 6) }]
          : [{ entidade_tipo: 'unidade', entidade_ref: 'nucleo.service', pontos }, { entidade_tipo: 'unidade', entidade_ref: 'docker.service', pontos: pontos.slice(0, 8) }, { entidade_tipo: 'outros', entidade_ref: 'outros', pontos: pontos.slice(0, 2) }];
      return ok({ grao: p.get('grao'), series });
    }
    if (c === '/api/v1/rede/ao-vivo') {
      return { status: 200, sse: `event: rede.amostra\ndata: ${JSON.stringify({ hora: iso(t), bps_entrada: 8e6, bps_saida: 2e6 })}\n\n` };
    }
    if (c === '/api/v1/rede/exposicao') return ok({ verificado_em: iso(t - 600), total_itens: 2, total_expostos: 1, itens: [{ proto: 'tcp', porta: 443, endereco: '0.0.0.0', classificacao: 'esperado', processo: 'caddy' }, { proto: 'tcp', porta: 5432, endereco: '0.0.0.0', classificacao: 'exposto_por_conteiner', processo: 'docker-proxy', diferenca: 'nova' }] });
    if (c === '/api/v1/rede/exposicao/verificar') return ok({ verificado_em: iso(t), itens: [], novos: [], firewall_conferido: false, aplicacao: { aplicado: true, pendente: [] } });
    if (c === '/api/v1/rede/borda' || c === '/api/v1/config/rede/borda') {
      const visao = () => ({
        config: this.rede.borda,
        diagnostico: { pior: 'aviso', itens: [{ codigo: 'escutas_fora_do_laco', nivel: 'aviso', texto: 'Sem borda, estas portas recebem direto da rede: tcp/0.0.0.0:443.', fazer: 'Escolha uma borda.' }] },
        plano: [{ onde: 'servidor', texto: 'Escolha um tipo para ver o passo a passo.', pela_api: false }],
        token_api: false,
        access: { modo: 'desligado', configurado: false },
      });
      if (c === '/api/v1/rede/borda' && metodo === 'GET') {
        const tipos = [['cloudflare_tunel', 'Cloudflare com túnel', true], ['cloudflare_proxy', 'Cloudflare com proxy (sem túnel)', true], ['proxy_proprio', 'Proxy próprio', false], ['tailscale', 'Rede privada', false], ['nenhuma', 'Nenhuma', false]];
        return ok({ ...visao(), tipos: tipos.map(([tipo, rotulo, tem_api]) => ({ tipo, rotulo, tem_api })), mudancas: [], access_contagem: {} });
      }
      if (c === '/api/v1/config/rede/borda' && metodo === 'PUT') {
        if (b.versao_base !== this.rede.borda.versao) return erro(409, 'borda.versao_divergente', 'Outra pessoa gravou a borda antes.');
        const nomes = ['host', 'conta', 'zona', 'nome_tunel', 'origem', 'app_access'];
        const comApi = ['cloudflare_tunel', 'cloudflare_proxy'].includes(b.tipo);
        this.rede.borda = { ...this.rede.borda, tipo: b.tipo, ...Object.fromEntries(nomes.map((k) => [k, comApi ? (b[k] ?? null) : null])), versao: this.rede.borda.versao + 1, atualizado_em: t, atualizado_por: this.eu.pessoa };
        return ok({ ...visao(), aplicacao: { aplicado: true, pendente: [] } });
      }
    }
    if (c === '/api/v1/rede/conexoes') return ok({ conexoes: [{ proto: 'tcp', local: '10.0.0.2:443', remoto: busca.includes('completo=1') ? '198.51.100.77:51234' : '198.51.100.0/24', estado: 'ESTAB', processo: 'caddy' }], fonte: 'proc', truncado: false });
    if (c === '/api/v1/config/rede' && metodo === 'GET') {
      return ok({
        config: this.rede.config,
        ajudante: true,
        gestor_detectado: this.rede.config.gestor_detectado,
        coletor_ligado: true,
        filtro_l7_ligado: true,
        interfaces_disponiveis: ['eth0'],
        interface_wan_detectada: 'eth0',
        resumo_escudos: {
          bloqueios_ativos_total: this.rede.bloqueios.length,
          ativos_manual: this.rede.bloqueios.length,
          ativos_auto_l7: 0,
          ativos_auto_l4: 0,
          eventos_escudo_24h: 0,
        },
      });
    }
    if (c === '/api/v1/config/rede' && metodo === 'PUT') {
      const n3 = b.gestao_firewall || b.porta_emergencia || b.receita || b.escudo_l4 === 'ligado' || b.escudo_l7 === 'ligado';
      if (n3) { const { desafio_id: _d, ...alvo } = b; const e = this.exigirDesafio(b, { acao: 'rede.config.atualizar', alvo }); if (e) return e; }
      for (const k of [
        'gestao_firewall', 'escudo_l4', 'escudo_l7', 'porta_emergencia',
        'contagem_ligada', 'intervalo_coleta_s', 'interface_wan', 'prazo_reversao_s',
        'escudo_l7_por_min', 'escudo_l7_por_hora', 'escudo_l4_novas_por_min',
        'cota_mensal_bytes', 'cota_direcao', 'cota_dia_inicio', 'cota_fuso',
        'cota_acao', 'cota_limitar_kbit', 'pico_piso_kbit',
      ]) if (b[k] !== undefined) this.rede.config[k] = b[k];
      this.rede.config.etag = `r${this.seq++}`;
      if (b.gestao_firewall || b.porta_emergencia || b.receita) return this.abrirAlteracao(b.porta_emergencia ? 'emergencia' : b.receita ? 'receita_firewall' : 'gestao', !!b.porta_emergencia);
      return ok({ config: this.rede.config });
    }
    if (c === '/api/v1/config/rede/portas' && metodo === 'GET') return ok({ regras_nossas: this.rede.portas, regras_de_fora: this.rede.deFora });
    if (c === '/api/v1/config/rede/portas' && metodo === 'POST') {
      const e = this.exigirDesafio(b); if (e) return e;
      if ([5432, 6379, 3306].includes(Number(b.porta_inicio)) && b.acao === 'abrir') return erro(422, 'rede.porta_proibida', 'Porta da lista restrita.');
      if (b.acao === 'abrir') this.rede.portas.push({ id: `p${this.seq++}`, acao: 'abrir', proto: b.proto, porta_inicio: b.porta_inicio, origens: b.origens, comentario: b.comentario });
      return this.abrirAlteracao('portas', false);
    }
    if ((m = /^\/api\/v1\/config\/rede\/portas\/([^/]+)$/.exec(c)) && metodo === 'DELETE') {
      const e = this.exigirDesafio(b); if (e) return e;
      this.rede.portas = this.rede.portas.filter((p) => p.id !== m[1]);
      return this.abrirAlteracao('portas', false);
    }
    if (c === '/api/v1/config/rede/bloqueios' && metodo === 'GET') return ok({ bloqueios: this.rede.bloqueios });
    if (c === '/api/v1/config/rede/bloqueios' && metodo === 'POST') {
      const bits = Number(String(b.cidr).split('/')[1]);
      if (bits < 24 || !b.expira_em || b.expira_em - agora() > 7 * 86400) { const { desafio_id: _d, ...alvo } = b; const e = this.exigirDesafio(b, { acao: 'rede.bloqueio.criar', alvo }); if (e) return e; }
      const [rede] = String(b.cidr).split('/');
      const cobre = this.rede.sessoes.filter((x) => (bits === 32 ? x.ip === rede : x.ip.split('.').slice(0, bits >> 3).join('.') === rede.split('.').slice(0, bits >> 3).join('.')));
      if (cobre.length && b.confirmar_derrubar !== true) return erro(409, 'rede.bloqueio_derruba_sessao', 'O bloqueio derruba sessão aberta.', { sessoes: cobre.map((x) => ({ pessoa: x.pessoa })) });
      this.rede.bloqueios.push({ id: `b${this.seq++}`, cidr: b.cidr, camada: b.camada, origem: 'manual', motivo: b.motivo, expira_em: b.expira_em });
      return ok({}, 201);
    }
    if ((m = /^\/api\/v1\/config\/rede\/bloqueios\/([^/]+)$/.exec(c)) && metodo === 'DELETE') {
      const alvo = this.rede.bloqueios.find((x) => x.id === m[1]);
      if (alvo && (Number(String(alvo.cidr).split('/')[1]) < 24 || !alvo.expira_em || alvo.expira_em - agora() > 7 * 86400)) { const e = this.exigirDesafio(b, { acao: 'rede.bloqueio.remover', alvo: { id: m[1] } }); if (e) return e; }
      this.rede.bloqueios = this.rede.bloqueios.filter((x) => x.id !== m[1]); return ok({}); }
    if (c === '/api/v1/config/rede/protegidos' && metodo === 'GET') return ok({ protegidos: this.rede.protegidos });
    if (c === '/api/v1/config/rede/protegidos' && metodo === 'POST') { this.rede.protegidos.push({ id: `prt_${String(this.seq++).padStart(8, '0')}`, cidr: b.cidr, motivo: b.motivo }); return ok({}, 201); }
    if (c === '/api/v1/config/rede/protegidos' && metodo === 'DELETE') {
      // O servidor remove pelo `?id=` (`c11_rede.rs`, `protegido_remover`), não pelo corpo.
      const id = new URLSearchParams(busca).get('id');
      if (!id || !ID_REDE_VALIDO.test(id)) return erro(400, 'rede.entrada_invalida', 'Parâmetro id ausente ou inválido.');
      if (!this.rede.protegidos.some((x) => x.id === id)) return erro(404, 'recurso.nao_encontrado', 'Proteção não encontrada.');
      this.rede.protegidos = this.rede.protegidos.filter((x) => x.id !== id);
      return ok({ id, aplicacao: { aplicado: false, pendente: [{ aplicador: 'filtro_l7', motivo: 'O filtro de pedidos web ainda não lê esta lista.' }] } });
    }
    if (c === '/api/v1/config/rede/banda/classes' && metodo === 'GET') return ok({ piso_interativo_pct: 20, classes: this.rede.classes, etag: 'bc1' });
    if (c === '/api/v1/config/rede/banda/classes' && metodo === 'PUT') {
      const e = this.exigirDesafio(b); if (e) return e;
      this.rede.classes = b.classes;
      return this.abrirAlteracao('banda_raiz', false);
    }
    if (c === '/api/v1/config/rede/banda/limites' && metodo === 'GET') return ok({ limites: this.rede.limites });
    // c11_rede.rs `limite_criar`/`limite_remover` (MutarAdminSemNivel3, sem Nível 3): 201 { limite } e
    // DELETE com o id na consulta (`?id=`, `id_da_consulta`) → 200 { id }; `/limites/{id}` não existe.
    if (c === '/api/v1/config/rede/banda/limites' && metodo === 'POST') {
      const v = validarLimite(b, this.rede.limites.length); if (v) return v;
      const limite = { id: idRede('lim', this.seq++), alvo_tipo: b.alvo_tipo, alvo_ref: b.alvo_ref, classe: b.classe, teto_saida_kbit: b.teto_saida_kbit ?? null, teto_entrada_kbit: b.teto_entrada_kbit ?? null, cota_mensal_bytes: b.cota_mensal_bytes ?? null, cota_acao: b.cota_acao || 'avisar', cota_limitar_kbit: b.cota_limitar_kbit ?? null, criado_por: 'ana', criado_em: t, atualizado_em: t };
      this.rede.limites.push(limite);
      return ok({ limite }, 201);
    }
    if (c === '/api/v1/config/rede/banda/limites' && metodo === 'PATCH') {
      const id = new URLSearchParams(busca).get('id');
      if (!id || !ID_REDE_VALIDO.test(id)) return erro(400, 'rede.entrada_invalida', 'Parâmetro id ausente ou inválido.');
      const idx = this.rede.limites.findIndex((x) => x.id === id);
      if (idx < 0) return erro(404, 'recurso.nao_encontrado', 'Limite não encontrado.');
      const v = validarLimite(b, 0); if (v) return v;
      const atual = this.rede.limites[idx];
      const limite = { ...atual, alvo_tipo: b.alvo_tipo, alvo_ref: b.alvo_ref, classe: b.classe, teto_saida_kbit: b.teto_saida_kbit ?? null, teto_entrada_kbit: b.teto_entrada_kbit ?? null, cota_mensal_bytes: b.cota_mensal_bytes ?? null, cota_acao: b.cota_acao || 'avisar', cota_limitar_kbit: b.cota_limitar_kbit ?? null, atualizado_em: t };
      this.rede.limites[idx] = limite;
      return ok({ limite });
    }
    if (c === '/api/v1/config/rede/banda/limites' && metodo === 'DELETE') {
      const id = new URLSearchParams(busca).get('id');
      if (!id || !ID_REDE_VALIDO.test(id)) return erro(400, 'rede.entrada_invalida', 'Parâmetro id ausente ou inválido.');
      if (!this.rede.limites.some((x) => x.id === id)) return erro(404, 'recurso.nao_encontrado', 'Limite não encontrado.');
      this.rede.limites = this.rede.limites.filter((x) => x.id !== id);
      return ok({ id });
    }
    if (c === '/api/v1/config/rede/politica') return ok({ versao_aplicada: 3, versoes: [{ versao: 3, hash: 'a1b2c3d4e5f6a7b8', motivo: 'abrir 443', quem: 'ana', quando: t - 3600, aplicada: true }, { versao: 2, hash: '0f0e0d0c0b0a0908', motivo: 'base', quem: 'ana', quando: t - 86400 }] });
    if (c === '/api/v1/config/rede/unidades' && metodo === 'GET') return ok({ ajudante: false, unidades: [{ unidade: 'orq-servico.service', classe: 'interativo', contagem_ligada: true }, { unidade: 'achados.service', classe: 'servicos', contagem_ligada: true }] });
    if ((m = /^\/api\/v1\/config\/rede\/alteracoes\/([^/]+)\/(confirmar|cancelar)$/.exec(c))) {
      if (!this.alteracao || this.alteracao.id !== m[1]) return erro(404, 'alteracao.inexistente', 'Sem alteração aberta.');
      if (m[2] === 'confirmar') {
        if (b.token_confirmacao !== this.alteracao.token) return erro(403, 'alteracao.token', 'Token errado.');
        if (this.alteracao.exige_prova && !this.alteracao.prova_vista) return erro(409, 'alteracao.sem_prova', 'Prova de acesso ainda não vista.');
      }
      this.alteracao = null;
      return ok({ estado: m[2] === 'confirmar' ? 'confirmada' : 'cancelada' });
    }

    // ------------------------------------------------------------------- Contas de agentes (C10-30)
    if (c === '/api/v1/config/agentes/contas' && metodo === 'GET') {
      const admin = this.ehAdmin();
      return ok({
        agentes: [
          { provedor: 'claude', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], pessoais_qtd: 1, teto_pessoais: 3, regra: 'propria_senao_time' },
          { provedor: 'antigravity', ligado: true, tipos_aceitos: ['login_assinatura'], pessoais_qtd: 0, teto_pessoais: 3, regra: 'sempre_time' },
          { provedor: 'codex', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], pessoais_qtd: 1, teto_pessoais: 3, regra: 'so_propria' },
        ],
        contas: admin ? this.contas : this.contas.filter((x) => x.escopo_conta === 'pessoal'),
        perfis_locais_nao_registrados: [PERFIL_LOCAL],
        provedores_desligados_no_no: [{ provedor: 'codex', no_id: 'no-pc', motivo: 'prova_isolamento_falhou', desligado_em: iso(t - 7200), prova_ok_em: iso(t - 60) }],
        provedores_sem_prova_no_no: [{ provedor: 'claude', no_id: 'no-pc' }],
        residuos: [{ conta_id: 'ct_api1', no_id: 'no-pc', motivo_local: 'arquivo_preso', desde: iso(t - 3600) }],
        logins_aguardando_administrador: admin ? [{ login_id: 'lg_pedido1', pessoa: 'bia', finalidade: 'conectar', provedor: 'claude', no_id: 'no-estacao' }] : [],
        fila: this.fila,
        avisos_vigentes: AVISOS,
      });
    }
    if (c === '/api/v1/agentes/limites') {
      return ok({ contas: [
        { provedor: 'claude', conta_id: 'ct_pessoal1', apelido: 'Minha Max', estado_conta: 'ativa', grupos: [{ grupo_cota: 'padrao', estado_grupo: 'livre', uso_5h_pct: 42, volta_5h_em: iso(t + 7200), uso_semanal_pct: 81, volta_semanal_em: iso(t + 86400 * 3) }], modelos_restritos: [] },
        { provedor: 'antigravity', conta_id: 'ct_time1', apelido: 'Time Antigravity', estado_conta: 'verificacao_pendente', grupos: [
          { grupo_cota: 'gemini', estado_grupo: 'livre', uso_5h_pct: 12, uso_semanal_pct: 30 },
          { grupo_cota: 'claude_gpt', estado_grupo: 'no_limite', uso_5h_pct: 97, volta_5h_em: iso(t + 1800), uso_semanal_pct: 96, volta_semanal_em: iso(t + 86400) },
        ], modelos_restritos: [] },
      ], resumo_por_grupo: [] });
    }
    if (c === '/api/v1/config/agentes/regras' && metodo === 'GET') return this.ehAdmin() ? ok({ regras: [{ pessoa: 'bia', provedor: 'claude', regra: 'propria_senao_time' }] }) : erro(403, 'papel.admin', 'Só administrador.');
    if (c === '/api/v1/config/agentes/regras' && metodo === 'PUT') { if (!this.ehAdmin()) return erro(403, 'papel.admin', 'Só administrador.'); const e = this.exigirDesafioAg(b, 'agente_conta.regras', { regras: b.regras }, 'nivel3'); if (e) return e; return ok({}); }
    if (c === '/api/v1/config/agentes/fila' && metodo === 'PUT') {
      if (b.troca_automatica && !this.fila.troca_automatica && !b.aviso_troca_versao) return erro(422, 'fila.aviso_troca', 'Ligar troca automática exige o aviso.');
      const est = ['menor_uso', 'renova_primeiro', 'ordem_fila', 'equilibrado'].includes(b.estrategia) ? b.estrategia : (this.fila.estrategia || 'renova_primeiro');
      this.fila = { ...this.fila, troca_automatica: b.troca_automatica, retornar_a_primaria: b.retornar_a_primaria, esperar_no_limite: b.esperar_no_limite, estrategia: est, itens: b.itens.map((x, i) => ({ ...x, posicao: i + 1 })), etag: `f${this.seq++}` };
      return ok({ fila: this.fila });
    }
    if (c === '/api/v1/config/agentes/consumo') {
      const porModelo = /agrupar=modelo/.test(busca);
      return ok({ de: '01/12', ate: '05/12', total: { turnos: 120, sessoes: 14 }, custos: [{ moeda: 'USD', custo_micros: 8400000 }], semanal_20x: { usd: 2100, fonte: 'config', calibrado_em: null }, linhas: porModelo
        ? [{ chave: 'claude-opus-5-5', turnos: 80, sessoes: 9, tokens_entrada: 900000, tokens_saida: 120000, participacao_pct: 66.7 }, { chave: 'gemini-3', turnos: 40, sessoes: 5, tokens_entrada: 300000, tokens_saida: 40000, participacao_pct: 33.3 }]
        : [{ chave: '@dev', turnos: 70, sessoes: 8, tokens_entrada: 700000, tokens_saida: 90000, participacao_pct: 58.3 }, { chave: '@front-ui', turnos: 50, sessoes: 6, tokens_entrada: 500000, tokens_saida: 70000, participacao_pct: 41.7 }] });
    }
    if (c === '/api/v1/config/agentes/contas' && metodo === 'POST') {
      if (b.escopo_conta === 'time' && !this.ehAdmin()) return erro(403, 'papel.admin', 'Conta do time é do administrador.');
      const resumo = { provedor: b.provedor, tipo: b.tipo, escopo_conta: b.escopo_conta, no_id: b.no_id };
      if (b.tipo === 'chave_api') resumo.cobranca_aviso_versao = b.cobranca && b.cobranca.aviso_versao;
      else {
        if (b.escopo_conta === 'time' && !(b.risco && b.risco.aceito && b.risco.aviso_versao === AVISOS.risco_time)) return erro(422, 'conta.risco_nao_aceito', 'Conta do time exige o aviso de risco.');
        resumo.risco_aviso_versao = b.escopo_conta === 'time' ? b.risco.aviso_versao : '';
      }
      // : criar conta não pede confirmação; desafio_id, se vier, ainda é conferido.
      if (b.desafio_id) { const e = this.exigirDesafioAg(b, 'agente_conta.criar', resumo, b.escopo_conta === 'time' ? 'nivel3' : 'titular'); if (e) return e; }
      if (b.tipo === 'chave_api') {
        if (!b.cobranca || !b.cobranca.ciente || !b.cobranca.aviso_versao) return erro(422, 'conta.cobranca', 'Aviso de cobrança exigido.');
        const id = `ct_${this.seq++}`;
        this.contas.push({ conta_id: id, escopo_conta: b.escopo_conta, provedor: b.provedor, tipo: 'chave_api', apelido: b.apelido, estado_conta: 'ativa', chave: { sufixo_mascarado: `••••${String(b.chave.valor).slice(-4)}` }, perfis: [], pode: { manter: true, renomear: true, pausar: true, remover: true }, etag: 'n' });
        return ok({ conta_id: id }, 201);
      }
      const id = `ct_${this.seq++}`;
      const lid = `lg_${this.seq++}`;
      this.contas.push({ conta_id: id, escopo_conta: b.escopo_conta, provedor: b.provedor, tipo: 'login_assinatura', apelido: b.apelido, estado_conta: 'login_vencido', motivo_estado: 'Login em andamento.', perfis: [], pode: { manter: true, renomear: true, pausar: true, remover: true, reautenticar: true, tornar_padrao: true }, etag: 'n' });
      const login = { login_id: lid, conta_id: id, provedor: b.provedor, no_id: b.no_id, estado: 'aguardando_pessoa', forma: 'endereco', conduz: true, endereco: 'https://login.fornecedor.teste/dispositivo?c=ABCD', host_endereco: 'login.fornecedor.teste', codigo_dispositivo: 'ABCD-1234', pede_codigo: true, tentativas_codigo: 0, expira_em: iso(t + 600) };
      this.logins.set(lid, login);
      return ok({ conta_id: id, login }, 202);
    }
    if ((m = /^\/api\/v1\/config\/agentes\/contas\/logins\/([^/]+)$/.exec(c))) {
      const l = this.logins.get(m[1]);
      return l ? ok({ login: l }) : erro(404, 'login.inexistente', 'Login não encontrado.');
    }
    if ((m = /^\/api\/v1\/config\/agentes\/contas\/logins\/([^/]+)\/(codigo|conferir|cancelar|assumir)$/.exec(c))) {
      if (m[2] === 'assumir') {
        if (!this.ehAdmin()) return erro(403, 'papel.admin', 'Só administrador.');
        const e = this.exigirDesafioAg(b, 'agente_login.assumir', { login_id: m[1] }, 'nivel3'); if (e) return e;
        const login = { login_id: m[1], provedor: 'claude', no_id: 'no-estacao', estado: 'aguardando_pessoa', conduz: true, comando_terminal: 'claude login', expira_em: iso(t + 600) };
        this.logins.set(m[1], login);
        return ok({ login });
      }
      const l = this.logins.get(m[1]);
      if (!l) return erro(404, 'login.inexistente', 'Login não encontrado.');
      l.estado = m[2] === 'cancelar' ? 'cancelado' : 'concluido';
      return ok({ login: l });
    }
    if ((m = /^\/api\/v1\/config\/agentes\/contas\/([^/]+)$/.exec(c)) && (metodo === 'PATCH' || metodo === 'DELETE')) {
      const conta = this.contas.find((x) => x.conta_id === m[1]);
      if (!conta) return erro(404, 'conta.inexistente', 'Conta não encontrada.');
      if (b.etag_base !== conta.etag) return erro(409, 'conta.etag', 'A conta mudou.');
      if (metodo === 'DELETE') { const e = this.exigirDesafioAg(b, 'agente_conta.remover', { conta_id: m[1] }, conta.escopo_conta === 'time' ? 'nivel3' : 'titular'); if (e) return e; this.contas = this.contas.filter((x) => x !== conta); return ok({ fase: 'removida' }, 202); }
      if (b.padrao && conta.tipo === 'chave_api') return erro(422, 'conta.api_nunca_padrao', 'Chave de API nunca é padrão.');
      if (conta.escopo_conta === 'time' && ['apelido', 'prioridade', 'sessoes_acordadas_max'].some((k) => k in b)) {
        const resumo = { conta_id: m[1] };
        for (const k of ['apelido', 'pausada', 'prioridade', 'sessoes_acordadas_max']) if (k in b) resumo[k] = k === 'apelido' ? String(b[k]).trim() : b[k];
        const e = this.exigirDesafioAg(b, 'agente_conta.editar', resumo, 'nivel3'); if (e) return e;
      }
      for (const k of ['apelido', 'pausada', 'padrao', 'prioridade', 'sessoes_acordadas_max']) if (b[k] !== undefined) conta[k] = b[k];
      conta.etag = `e${this.seq++}`;
      return ok({ conta });
    }
    if ((m = /^\/api\/v1\/config\/agentes\/contas\/([^/]+)\/(chave|acessos)$/.exec(c)) && metodo === 'PUT') {
      const conta = this.contas.find((x) => x.conta_id === m[1]);
      const e = m[2] === 'chave'
        ? this.exigirDesafioAg(b, 'agente_conta.chave', { conta_id: m[1], cobranca_aviso_versao: b.cobranca && b.cobranca.aviso_versao }, conta && conta.escopo_conta === 'time' ? 'nivel3' : 'titular')
        : this.exigirDesafioAg(b, 'agente_conta.acessos', { conta_id: m[1], quem_usa: b.quem_usa, acessos: [...new Set(b.acessos || [])] }, 'nivel3');
      if (e) return e;
      if (m[2] === 'acessos' && !this.ehAdmin()) return erro(403, 'papel.admin', 'Só administrador.');
      return ok({});
    }
    if ((m = /^\/api\/v1\/config\/agentes\/contas\/([^/]+)\/(reautenticar|materializar|conferir|verificacao|verificacao-concluida|residuos)$/.exec(c))) {
      const conta = this.contas.find((x) => x.conta_id === m[1]);
      const time = !!conta && conta.escopo_conta === 'time';
      if (m[2] === 'residuos') { const e = this.exigirDesafioAg(b, 'agente_conta.residuo_resolver', { conta_id: m[1], no_id: b.no_id }, time ? 'nivel3' : 'titular'); if (e) return e; }
      // Reautenticar / materializar: administrador em conta do time prova Nível 3; o resto, titular.
      if (m[2] === 'reautenticar' || m[2] === 'materializar') { const e = this.exigirDesafioAg(b, `agente_conta.${m[2]}`, { conta_id: m[1], no_id: b.no_id }, time && this.ehAdmin() ? 'nivel3' : 'titular'); if (e) return e; }
      if (m[2] === 'verificacao') {
        if (time) { const alvo = { conta_id: m[1] }; if (b.no_id !== undefined) alvo.no_id = b.no_id; const e = this.exigirDesafioAg(b, 'agente_conta.verificacao', alvo, 'nivel3'); if (e) return e; }
        return ok({ endereco: 'https://login.fornecedor.teste/verificar', expira_em: t + 300 });
      }
      // verificacao_concluida (agentes_rotas.rs:6540) não pede prova; corpo só {no_id?} no esquema. Quem prova
      // `agente_conta.verificacao` é o consultar_verificacao (POST …/verificacao, :6198).
      if (m[2] === 'verificacao-concluida') { const conta = this.contas.find((x) => x.conta_id === m[1]); if (conta) { conta.estado_conta = 'ativa'; conta.motivo_estado = null; } }
      if (m[2] === 'reautenticar' || m[2] === 'materializar') {
        const lid = `lg_${this.seq++}`;
        const login = { login_id: lid, conta_id: m[1], provedor: 'claude', no_id: b.no_id, estado: 'aguardando_pessoa', conduz: true, comando_terminal: 'claude login', expira_em: iso(t + 600) };
        this.logins.set(lid, login);
        return ok({ login }, 202);
      }
      return ok({});
    }
    if ((m = /^\/api\/v1\/config\/agentes\/contas\/(importar|adotar)$/.exec(c))) {
      if (m[1] === 'importar' && !this.ehAdmin()) return erro(403, 'papel.admin', 'Só administrador.');
      const time = b.escopo_conta === 'time';
      if (time && !(b.risco && b.risco.aceito && b.risco.aviso_versao === AVISOS.risco_time)) return erro(422, 'conta.risco_nao_aceito', 'Conta do time exige o aviso de risco.');
      const rv = time ? b.risco.aviso_versao : '';
      const perfil = PERFIL_LOCAL;
      if (m[1] === 'adotar' && time && !this.ehAdmin()) return erro(403, 'papel.admin', 'Só administrador.');
      // : como a criação, o desafio é opcional; com ele, vale a conferência de antes.
      const e = !b.desafio_id ? null : m[1] === 'importar'
        ? this.exigirDesafioAg(b, 'agente_conta.importar', { provedor: b.provedor, escopo_conta: b.escopo_conta, no_id: b.no_id, caminho: b.caminho, risco_aviso_versao: rv }, 'nivel3')
        : this.exigirDesafioAg(b, 'agente_conta.adotar', { provedor: perfil.agente, escopo_conta: b.escopo_conta, no_id: b.no_id, perfil: b.perfil, risco_aviso_versao: rv }, time ? 'nivel3' : 'titular');
      if (e) return e;
      return ok({ conta_id: `ct_${this.seq++}` }, 201);
    }
    if ((m = /^\/api\/v1\/config\/agentes\/provedores\/([^/]+)\/(provar|liberar)$/.exec(c))) {
      if (m[2] === 'liberar' && !this.ehAdmin()) return erro(403, 'papel.admin', 'Só administrador.');
      // Dúvida (Leo): a prova, como a criação, tem desafio opcional; liberar segue Nível 3.
      const e = m[2] === 'provar' && !b.desafio_id ? null
        : this.exigirDesafioAg(b, `agente_conta.provedor_${m[2]}`, { provedor: m[1], no_id: b.no_id }, m[2] === 'liberar' ? 'nivel3' : 'titular');
      if (e) return e;
      if (m[2] === 'liberar' && this.liberacaoInvalida) { this.liberacaoInvalida = false; return erro(409, 'provedor.liberacao_invalida', 'A prova de isolamento não vale mais.'); }
      return ok({}, 202);
    }

    // ------------------------------------------------------------------- Configurações gerais
    // c3_conta.rs: GET `ler_conta` (sem etag) e PATCH `alterar_conta` só com `nome` (1..120, sem controle).
    if (c === '/api/v1/config/conta' && metodo === 'GET') {
      const eu = this.pessoas.find((p) => p.pessoa === this.eu.pessoa) || {};
      return ok({ pessoa: this.eu.pessoa, nome: txtNome(this.nomesConta.get(this.eu.pessoa) || eu.nome || this.eu.pessoa), email_mascarado: eu.email_mascarado || 'a***@e***.com', papel: this.eu.papel, escopo_acesso: this.eu.escopo_acesso, origem_auth: 'local', dois_passos: { ativo: this.doisPassosAtivo, codigos_restantes: this.doisPassosAtivo ? this.codigosRestantes : 0 }, passkeys: this.passkeys.length, criado_em: t - 86400 * 90, atualizado_em: t });
    }
    if (c === '/api/v1/config/conta/passkeys' && metodo === 'GET') {
      return ok({ passkeys: this.passkeys.map((pk) => ({ ...pk })) });
    }
    if (c === '/api/v1/config/conta/passkeys/registrar/iniciar' && metodo === 'POST') {
      if (!this.webauthnLigado) return erro(501, 'servidor.nao_ligado', 'Passkey não configurada nesta instalação ([cadernos.c3_conta.webauthn]).');
      const { desafio_id: _d, ...resto } = b;
      const e = this.exigirDesafio(b, { acao: 'conta.passkey_registrar', alvo: resto, tipo: 'titular' }); if (e) return e;
      const id = `reg_${String(this.seq++).padStart(32, '0')}`;
      const expira_em = t + 120;
      this.passkeysRegDesafios.set(id, { expira_em, pessoa: this.eu.pessoa });
      const eu = this.pessoas.find((p) => p.pessoa === this.eu.pessoa) || {};
      const nome = txtNome(this.nomesConta.get(this.eu.pessoa) || eu.nome || this.eu.pessoa);
      return ok({
        desafio_id: id,
        opcoes_webauthn: {
          challenge: Buffer.from(`desafio-${id}`).toString('base64url'),
          rpId: this.rpId,
          rpName: 'CorpPane',
          userId: Buffer.from(this.eu.pessoa).toString('base64url'),
          userName: this.eu.pessoa,
          userDisplayName: nome,
          userVerification: 'required',
          residentKey: 'required',
          pubKeyCredParams: [-7, -8, -257],
          excludeCredentialIds: this.passkeys.map((pk) => pk.credencial_id_b64 || pk.id),
          timeoutMs: 120000,
        },
        expira_em,
      });
    }
    if (c === '/api/v1/config/conta/passkeys/registrar/concluir' && metodo === 'POST') {
      if (!this.webauthnLigado) return erro(501, 'servidor.nao_ligado', 'Passkey não configurada nesta instalação ([cadernos.c3_conta.webauthn]).');
      if (Object.keys(b).some((k) => !['desafio_id', 'resposta', 'apelido'].includes(k))) return erro(400, 'pedido.invalido', 'Campo desconhecido no corpo.');
      const did = String(b.desafio_id || '').trim();
      if (!/^[A-Za-z0-9_-]{32,128}$/.test(did)) return erro(400, 'pedido.invalido', 'desafio_id inválido.');
      const apelidoCru = b.apelido === undefined || b.apelido === null ? '' : String(b.apelido).trim();
      const apelido = apelidoCru || 'Passkey';
      if ([...apelido].length > 60 || /\p{Cc}/u.test(apelido)) return erro(400, 'pedido.invalido', 'apelido de até 60 caracteres, sem caractere de controle.');
      const resp = b.resposta && typeof b.resposta === 'object' ? b.resposta : null;
      const camposResp = ['credentialIdB64url', 'clientDataJsonB64url', 'attestationObjectB64url'];
      if (!resp || Object.keys(resp).some((k) => !camposResp.includes(k)) || camposResp.some((k) => typeof resp[k] !== 'string' || !resp[k])) {
        return erro(400, 'pedido.invalido', 'resposta WebAuthn inválida.');
      }
      const pend = this.passkeysRegDesafios.get(did);
      if (!pend || pend.pessoa !== this.eu.pessoa || pend.expira_em <= t) return erro(403, 'auth.desafio_expirado', 'O registro da Passkey venceu ou já foi usado; comece de novo.');
      this.passkeysRegDesafios.delete(did);
      const nova = {
        id: `passkey_${String(this.seq++).padStart(16, '0')}`,
        apelido,
        criado_em: t,
        suporta_uv: true,
      };
      this.passkeys.push(nova);
      return ok({ passkey: { ...nova } });
    }
    if ((m = /^\/api\/v1\/config\/conta\/passkeys\/([^/]+)$/.exec(c)) && metodo === 'DELETE') {
      const id = decodeURIComponent(m[1]).trim();
      if (!id || id.length > 128 || !/^[A-Za-z0-9_-]+$/.test(id)) return erro(400, 'pedido.invalido', 'Identificador de Passkey inválido.');
      if (Object.keys(b).some((k) => k !== 'desafio_id')) return erro(400, 'pedido.invalido', 'Esta rota só aceita desafio_id.');
      const e = this.exigirDesafio(b, { acao: 'conta.passkey_remover', alvo: { id }, tipo: 'titular' }); if (e) return e;
      const idx = this.passkeys.findIndex((pk) => pk.id === id);
      if (idx < 0) return erro(404, 'recurso.nao_encontrado', 'Passkey não encontrada.');
      if (this.exige2fa && !this.doisPassosAtivo && this.passkeys.length <= 1) {
        return erro(409, 'auth.ultimo_fator_obrigatorio', 'Não é possível remover a última Passkey enquanto 2FA for obrigatório e TOTP estiver desligado.');
      }
      this.passkeys.splice(idx, 1);
      return ok({ id, versao_seguranca: 2, sessoes_encerradas: 1 });
    }
    if (c === '/api/v1/config/conta' && metodo === 'PATCH') {
      if (b.nome === undefined) return erro(400, 'pedido.invalido', 'Nada para alterar (campo aceito: nome).');
      const nome = String(b.nome).trim();
      if (!nome || [...nome].length > 120 || /\p{Cc}/u.test(nome)) return erro(400, 'pedido.invalido', 'Nome de 1 a 120 caracteres, sem caractere de controle.');
      this.nomesConta.set(this.eu.pessoa, nome);
      return ok({ pessoa: this.eu.pessoa, nome });
    }
    // c3_conta.rs trocar_senha: `{ senha_nova, desafio_id }`, prova do titular `conta.senha_trocar`, alvo `{}`.
    if (c === '/api/v1/config/conta/senha' && metodo === 'POST') {
      const e = this.exigirDesafio(b, { acao: 'conta.senha_trocar', alvo: {}, tipo: 'titular' }); if (e) return e;
      this.senhaTrocada = true;
      return ok({});
    }
    if (c === '/api/v1/config/conta/sessoes' && metodo === 'GET') return ok({ sessoes: [{ id: 's1', aparelho: 'Chrome no Linux', local: 'São Paulo', ultimo_uso: iso(t), atual: true }, { id: 's2', aparelho: 'Celular', local: 'Rio', ultimo_uso: iso(t - 7200) }] });
    if (c === '/api/v1/config/conta/sessoes' && metodo === 'DELETE') return ok({});
    // c3_conta.rs: iniciar só com `desafio_id` opcional (reconfigurar: titular `conta.dois_passos_reconfigurar`,
    // alvo `{}`), devolve `otpauth_uri` e `segredo_manual`; confirmar `{ codigo }`; regenerar titular
    // `conta.codigos_regenerar`, alvo `{}`.
    const codigos = () => Array.from({ length: 8 }, (_, i) => `R${i}X-${1000 + i}`);
    if (c === '/api/v1/config/conta/dois-passos/iniciar' && metodo === 'POST') {
      if (Object.keys(b).some((k) => k !== 'desafio_id')) return erro(400, 'requisicao.invalida', 'Esta rota só aceita desafio_id.');
      if (b.desafio_id) { const e = this.exigirDesafio(b, { acao: 'conta.dois_passos_reconfigurar', alvo: {}, tipo: 'titular' }); if (e) return e; }
      return ok({ otpauth_uri: 'otpauth://totp/Nucleo:ana?secret=JBSWY3DPEHPK3PXP', segredo_manual: 'JBSW Y3DP EHPK 3PXP', expira_em: t + 600 });
    }
    if (c === '/api/v1/config/conta/dois-passos/confirmar' && metodo === 'POST') return /^\d{6}$/.test(String(b.codigo || '')) ? ok({ codigos_recuperacao: codigos() }) : erro(400, 'totp.codigo', 'Código inválido.');
    if (c === '/api/v1/config/conta/dois-passos/codigos-recuperacao/regenerar' && metodo === 'POST') {
      const e = this.exigirDesafio(b, { acao: 'conta.codigos_regenerar', alvo: {}, tipo: 'titular' }); if (e) return e;
      return ok({ codigos_recuperacao: codigos() });
    }
    if (c === '/api/v1/config/pessoas' && metodo === 'GET') {
      return ok({ pessoas: this.pessoas, projetos: [{ id: 'trabalho', nome: 'Trabalho' }, { id: 'cliente-x', nome: 'Cliente X' }] });
    }
    // impacto_desativacao (c3_pessoas.rs, PES-07/EP10-10): só nomes, nunca valores.
    if ((m = /^\/api\/v1\/config\/pessoas\/([^/]+)\/impacto-desativacao$/.exec(c)) && metodo === 'GET') {
      const p = this.pessoas.find((x) => x.pessoa === decodeURIComponent(m[1]));
      if (!p) return erro(404, 'recurso.nao_encontrado', 'Pessoa não encontrada.');
      return ok({
        pessoa: p.pessoa, estado: p.estado,
        impacto: { areas: ['trabalho'], apps: ['achados'], sessoes_web_ativas: 2, aparelhos_ativos: 1, agenda_itens_ligados: 3, chaves_para_rotacionar: ['OPENAI_KEY'], contas_agente_pessoais: [{ conta_id: 'ct_bia1', provedor: 'claude' }], contas_agente_time_em_nos_da_pessoa: [] },
      });
    }
    // suspender (c3_pessoas.rs, C3-19.3): corpo só com desafio_id (senão 400 contrato.campo_invalido),
    // 404, 409 conta.ja_suspensa, e só então o Nível 3 `pessoas.suspender` com alvo { pessoa }.
    if ((m = /^\/api\/v1\/config\/pessoas\/([^/]+)\/suspender$/.exec(c)) && metodo === 'POST') {
      const { desafio_id: _d, ...resto } = b;
      if (Object.keys(resto).length) return erro(400, 'contrato.campo_invalido', 'Esta rota só aceita desafio_id no corpo.');
      const pessoa = decodeURIComponent(m[1]);
      const p = this.pessoas.find((x) => x.pessoa === pessoa);
      if (!p) return erro(404, 'recurso.nao_encontrado', 'Pessoa não encontrada.');
      if (p.estado === 'suspensa') return erro(409, 'conta.ja_suspensa', 'A conta já está suspensa.');
      const e = this.exigirDesafio(b, { acao: 'pessoas.suspender', alvo: { pessoa }, tipo: 'nivel3' }); if (e) return e;
      p.estado = 'suspensa';
      this.suspensoes.push(pessoa);
      return ok({
        pessoa: { pessoa, email: `${pessoa}@exemplo.com`, nome: p.nome, papel: p.papel, escopo_acesso: 'completo', estado: 'suspensa', dois_passos_ativo: !!p.dois_passos, tem_senha: true, usuario_so: null, criado_em: t - 86400 * 30, atualizado_em: t, desativado_em: t },
        cascata: { sessoes_web_derrubadas: 2, areas_derrubadas: 1, apps: { sessoes: 0, bilhetes: 0 }, terminais: 0, ptys_encerrados: 0, navegador: null, agenda: null, pendencias: [] },
      });
    }
    if ((m = /^\/api\/v1\/config\/pessoas\/([^/]+)$/.exec(c)) && metodo === 'PATCH') {
      // editar_pessoa (c3_pessoas.rs): toda edição prova Nível 3 `pessoas.editar` com alvo = corpo sem
      // desafio_id + pessoa; sem etag_base (CorpoEditarPessoa, deny_unknown_fields; o esquema recusa antes).
      const { desafio_id: _d, ...resto } = b;
      if (!Object.keys(resto).length) return erro(400, 'requisicao.invalida', 'Nada a alterar.');
      const e = this.exigirDesafio(b, { acao: 'pessoas.editar', alvo: { ...resto, pessoa: decodeURIComponent(m[1]) }, tipo: 'nivel3' }); if (e) return e;
      if (b.papel === 'usuario' && m[1] === 'ana') return erro(409, 'pessoa.unico_admin', 'Único administrador.');
      return ok({});
    }
    if ((m = /^\/api\/v1\/config\/pessoas\/([^/]+)(\/sessoes)?$/.exec(c)) && metodo === 'DELETE') {
      if (!m[2]) { const e = this.exigirDesafio(b); if (e) return e; }
      return ok({});
    }
    if ((m = /^\/api\/v1\/config\/pessoas\/([^/]+)\/historico$/.exec(c))) return ok({ acoes: [{ em: iso(t - 60), acao: 'entrou', alvo: 'web' }] });
    // definir_membros (c3_admin.rs, C3-24 + A4): admin pessoa; CorpoMembros {etag_base, membros[{pessoa, papel_area}]}
    // (deny_unknown_fields → 400 contrato.campo_invalido; etag_base obrigatório, 1..128; > 500 → 400); área 404/409
    // (arquivada); conta 404 conta.nao_encontrada / so_apps 409 area.so_apps_proibido; CAS antes da prova: etag_base ≠
    // etag_membros → 409 area.conflito_versao {etag_atual}, sem gastar a confirmação; Nível 3 `areas.membros_definir`
    // com alvo = corpo sem desafio_id + area (com o etag_base); a transação confere de novo (`conflitoMembrosDepoisDaProva`
    // simula outra escrita entre a prova e o commit); responde {area, etag_membros, membros, cascata, ajudante}.
    if ((m = /^\/api\/v1\/areas\/([^/]+)\/membros$/.exec(c)) && metodo === 'PUT') {
      if (!this.ehAdmin()) return erro(403, 'acesso.proibido', 'Só administrador.');
      const { desafio_id: _d, ...resto } = b;
      const campo = () => erro(400, 'contrato.campo_invalido', 'Corpo fora do contrato desta rota.');
      if (Object.keys(resto).some((k) => !['membros', 'etag_base'].includes(k)) || !Array.isArray(resto.membros)) return campo();
      if (typeof resto.etag_base !== 'string' || !resto.etag_base.trim() || resto.etag_base.length > 128) return erro(400, 'contrato.campo_invalido', 'etag_base inválido.');
      if (resto.membros.some((x) => !x || typeof x !== 'object' || Object.keys(x).some((k) => !['pessoa', 'papel_area'].includes(k))
        || typeof x.pessoa !== 'string' || !['administrador', 'operador', 'somente_leitura'].includes(x.papel_area))) return campo();
      if (resto.membros.length > 500) return erro(400, 'contrato.campo_invalido', 'Lista de membros longa demais.');
      const area = decodeURIComponent(m[1]);
      const reg = this.areasMembros.get(area);
      if (!reg) return erro(404, 'area.nao_encontrada', 'Área não encontrada.');
      if (reg.arquivada) return erro(409, 'recurso.conflito', 'Esta área está arquivada.');
      for (const x of resto.membros) {
        const conta = this.pessoas.find((p) => p.pessoa === x.pessoa.trim().toLowerCase());
        if (!conta) return erro(404, 'conta.nao_encontrada', 'Conta não encontrada.');
        if (conta.escopo_acesso === 'so_apps') return erro(409, 'area.so_apps_proibido', 'Conta so_apps não pode ser membro de área.');
      }
      const conflito = () => erro(409, 'area.conflito_versao', 'Os membros da área mudaram desde que foram lidos; recarregue antes de salvar.', { etag_atual: etagMembros(reg.membros) });
      if (resto.etag_base !== etagMembros(reg.membros)) return conflito();
      const e = this.exigirDesafio(b, { acao: 'areas.membros_definir', alvo: { ...resto, area }, tipo: 'nivel3' }); if (e) return e;
      if (this.conflitoMembrosDepoisDaProva) {
        const outra = this.conflitoMembrosDepoisDaProva;
        this.conflitoMembrosDepoisDaProva = null;
        reg.membros.push({ ...outra, adicionado_em: t });
        return conflito();
      }
      const vistos = new Set();
      reg.membros = resto.membros.filter((x) => !vistos.has(x.pessoa) && vistos.add(x.pessoa)).map((x) => ({ pessoa: x.pessoa.trim().toLowerCase(), papel_area: x.papel_area, adicionado_em: t }));
      this.membrosGravados.push({ area, membros: reg.membros.map((x) => x.pessoa) });
      return ok({ area, etag_membros: etagMembros(reg.membros), membros: reg.membros, cascata: {}, ajudante: 'pendente' });
    }
    if (c === '/api/v1/config/convites' && metodo === 'GET') return ok({ convites: [{ id: 'cv1', email_mascarado: 'c***@e***.com', papel: 'usuario', expira_em: iso(t + 6 * 86400) }] });
    if (c === '/api/v1/config/convites' && metodo === 'POST') { if (b.papel === 'administrador') { const { desafio_id: _d, ...alvo } = b; const e = this.exigirDesafio(b, { acao: 'convites.criar', alvo }); if (e) return e; } return ok({ id: `cv${this.seq++}` }, 201); }
    if (/^\/api\/v1\/config\/convites\/[^/]+(\/reenviar)?$/.test(c)) return ok({});
    if (c === '/api/v1/config/avisos' && metodo === 'GET') return ok({ ok: true, navegador: false, resumo_email: 'diario', gatilhos: { permissao: { push: true, email: false }, duvida: { push: true } }, silencio: { ligado: true, inicio: '22:00', fim: '07:00', excecoes_criticas: true }, som: { ligado: true, timbre: 'sino' }, etag: 'av1' });
    if (c === '/api/v1/config/avisos' && metodo === 'PUT') return ok({ ok: true, ...b, etag: 'av2' });
    if (c === '/api/v1/config/avisos/aparelhos' && metodo === 'POST') return ok({ ok: true, enviado: true, aparelho_id: b.aparelho_id });
    if (c === '/api/v1/aparelhos' && metodo === 'GET') return ok({ ok: true, aparelhos: [{ id: 'ap1', aparelho_id: 'ap1', nome: 'Pixel da Ana', plataforma: 'android', escopo: 'operacao', criado_em: t - 3600, ultimo_uso: t - 300, ultimo_uso_em: t - 300, atual: false }] });
    if (c === '/api/v1/aparelhos/parear') {
      // CorpoParear: {escopo_sugerido} (o esquema já recusa `escopo` antes de chegar aqui).
      // m1_aparelhos.rs `parear` não leva prova: o pedido que nasce `admin` passa a exigir Nível 3 no confirmar.
      const pendentes = [...this.pareamentos.values()].filter((x) => x.estado === 'pendente');
      if (pendentes.length >= 4) return erro(429, 'pareamento_pendentes_demais', 'pedidos de pareamento pendentes demais; conclua ou espere um vencer', { retry_after_s: 95, teto: 'pessoa' });
      const id = `pa_${this.seq++}`;
      // O aparelho declara nome e plataforma no início (CM-10); o do mundo traz marcação, que a tela mostra como texto.
      this.pareamentos.set(id, { estado: 'pendente', erros: 0, nome: 'Pixel <b>da Bia</b>', plataforma: 'android', expira: agora() + 120, admin: b.escopo_sugerido === 'admin' });
      return ok({ desafio_id: id, qr_modulos: qrFalso(25), codigo_curto: 'AB12-34CD56', qr_some_em: iso(t + 60), expira_em: iso(t + 120) }, 201);
    }
    if ((m = /^\/api\/v1\/aparelhos\/parear\/([^/]+)$/.exec(c)) && metodo === 'GET') {
      // ler_pareamento (m1_aparelhos.rs): só o pedido à espera da confirmação, nunca o SAS.
      const p = this.pareamentos.get(decodeURIComponent(m[1]));
      if (!p) return erro(404, 'pareamento_nao_encontrado', 'pedido de pareamento não encontrado');
      if (p.estado === 'queimado') return erro(409, 'pareamento_queimado', 'desafio de pareamento já encerrado ou queimado');
      if (p.estado === 'confirmado') return erro(409, 'pareamento_ja_consumido', 'pedido de pareamento já consumido');
      if (this.aparelhoAindaNaoLeu) return erro(409, 'pareamento_fase_invalida', 'o aparelho ainda não leu o pedido');
      return ok({
        desafio_id: decodeURIComponent(m[1]), estado: 'aguardando_confirmacao', nome: p.nome, plataforma: p.plataforma,
        algoritmo: 'ed25519', chave_publica: Buffer.from('chave-publica-do-aparelho-32b').toString('base64url'),
        exige_nivel3: p.admin, expira_em: p.expira, nivel3: this.nivel3Pareamento(decodeURIComponent(m[1]), p),
      });
    }
    if ((m = /^\/api\/v1\/aparelhos\/parear\/([^/]+)\/confirmar$/.exec(c))) {
      const p = this.pareamentos.get(decodeURIComponent(m[1]));
      if (!p) return erro(404, 'pareamento_inexistente', 'desafio de pareamento não encontrado');
      if (p.estado !== 'pendente') return erro(409, 'pareamento_queimado', 'desafio de pareamento já encerrado ou queimado');
      if (!/^\d{4}$/.test(String(b.sas || ''))) return erro(400, 'requisicao.invalida', 'SAS inválido.');
      if (b.sas === '0000') {
        p.erros += 1;
        if (p.erros >= 3) { p.estado = 'queimado'; return erro(409, 'pareamento_queimado', 'desafio de pareamento já encerrado ou queimado'); }
        return erro(409, 'sas_divergente', 'o código do aparelho não confere');
      }
      // confirmar_efeito: admin (ou pedido que nasceu admin) exige `desafio_nivel3_id` com o alvo do GET.
      const escopo = String(b.escopo || '');
      if (escopo === 'admin' || p.admin) {
        if (!b.desafio_nivel3_id) return erro(403, 'auth.nivel3_obrigatorio', 'Nível 3 exigido.', { acao: 'aparelhos.parear', tipo: 'admin_nivel3' });
        const e = this.exigirDesafio({ desafio_id: b.desafio_nivel3_id }, { acao: 'aparelhos.parear', alvo: this.alvoPareamento(decodeURIComponent(m[1]), p, escopo), tipo: 'nivel3' }); if (e) return e;
      }
      p.estado = 'confirmado';
      p.escopo = escopo;
      return ok({ aparelho_id: 'ap2' });
    }
    if (/^\/api\/v1\/aparelhos\/[^/]+\/revogar$/.test(c)) return ok({});
    if (c === '/api/v1/config/roteador' && metodo === 'GET') return ok({ roteador: { modelo: 'haiku', modelos_disponiveis: ['haiku', 'sonnet'], incluir_fora_caixa: false, segundo_plano: true }, classe_modo: 'pergunta_sempre', recuperacao: { retomar_apos_min: 30, lembrete_fechamento: true, contingencia_cota: true }, limites_maquina: [{ no_id: 'no-estacao', maquina: 'VPS', max_sessoes: 4, min: 1, max: 16 }], etag: 'ro1' });
    if (c === '/api/v1/config/roteador' && metodo === 'PUT') return ok({});
    if (c === '/api/v1/config/ditado' && metodo === 'GET') return ok({ motor: 'local', idioma: 'pt-BR', pontuacao: true, vocabulario: true, atalho: 'Alt+D', etag: 'di1' });
    if (c === '/api/v1/config/ditado' && metodo === 'PUT') return ok({});
    if (c === '/api/v1/config/voz' && metodo === 'GET') return ok({ stt: { modo: 'auto', provedor: 'local', modelo: '', chave_configurada: false, chave_sufixo: '', modelo_local_disponivel: true }, tts: { modo: 'navegador', provedor: 'navegador', modelo: '', voz: '', velocidade: 1, chave_configurada: false, chave_sufixo: '' }, idioma: 'pt-BR', pontuacao: true, vocabulario: true, atalho: 'Alt+D', auto_ler_respostas: false, provedores_stt: [], provedores_tts: [], etag: 'vz1' });
    if (c === '/api/v1/config/voz' && metodo === 'PUT') return ok({ etag: 'vz2' });
    if (c === '/api/v1/voz/transcrever' && metodo === 'POST') return ok({ texto: 'áudio transcrito', duracao_ms: 1200, motor_usado: 'local', idioma: 'pt-BR' });
    if (c === '/api/v1/voz/falar' && metodo === 'POST') return ok({ modo: 'navegador', texto: String(b.texto || ''), idioma: 'pt-BR', velocidade: 1, voz: '' });
    // c3_aparencia.rs: `versao` texto (16 hex), pública só ok/paleta/matiz/versao, GET da config para
    // qualquer pessoa logada, PUT só admin e matiz só na grade.
    const apAtual = () => {
      const a = this.aparenciaEmpresa || { paleta: 'grade', matiz: 268, atualizado_em: 0 };
      const versao = createHash('sha256').update(`${a.paleta}:${a.matiz === null ? 'None' : `Some(${a.matiz})`}:${a.atualizado_em}`).digest('hex').slice(0, 16);
      return { paleta: a.paleta, matiz: a.matiz, atualizado_em: a.atualizado_em, versao };
    };
    if (c === '/api/v1/publico/aparencia' && metodo === 'GET') { const { paleta, matiz, versao } = apAtual(); return ok({ paleta, matiz, versao }); }
    if (c === '/api/v1/config/aparencia' && metodo === 'GET') return ok(apAtual());
    if (c === '/api/v1/config/aparencia' && metodo === 'PUT') {
      if (!this.ehAdmin()) return erro(403, 'acesso.proibido', 'Apenas administradores.');
      const paleta = String(b.paleta || '').trim();
      if (!['grade', 'oldschool', 'matrix', 'ambar', 'contraste', 'neutro', 'noturno', 'solar', 'sepia', 'lavanda'].includes(paleta)) return erro(400, 'contrato.campo_invalido', 'Paleta inválida.');
      const temMatiz = b.matiz !== undefined && b.matiz !== null;
      if (temMatiz && paleta !== 'grade') return erro(400, 'contrato.campo_invalido', 'Matiz só se aplica à paleta "grade".');
      if (temMatiz && !(Number.isInteger(b.matiz) && b.matiz >= 0 && b.matiz <= 355 && (b.matiz % 5 === 0 || b.matiz === 268))) return erro(400, 'contrato.campo_invalido', 'Matiz inválida.');
      const antes = (this.aparenciaEmpresa && this.aparenciaEmpresa.atualizado_em) || 0;
      this.aparenciaEmpresa = { paleta, matiz: temMatiz ? b.matiz : null, atualizado_em: Math.max(Date.now(), antes + 1) };
      return ok(apAtual());
    }
    if (c === '/api/v1/config/empresa' && metodo === 'GET') return ok({ nome: 'Nerd Teste', fuso: 'America/Sao_Paulo', idioma: 'pt-BR', primeiro_dia: 'domingo', projetos: [{ id: 'trabalho', nome: 'Trabalho', integrantes: 2, pasta: 'trabalho' }], primeiros_passos: { feitos: ['empresa', 'agentes'] }, etag: 'em1' });
    if (c === '/api/v1/config/empresa' && metodo === 'PUT') return ok({});
    if (c === '/api/v1/config/instalacao' && metodo === 'GET') return ok({ modo: 'sozinho', organizacao: 'Nerd Teste', endereco: 'https://base.nucleo.teste', escuta_loopback: true, tunel: { ativo: true, tls_ok: true }, copia: { ultima_em: iso(t - 3 * 3600), ok: true, agenda: '03:00', retencao_dias: 14 }, etag: 'in1' });
    if (c === '/api/v1/config/instalacao' && metodo === 'POST') { const e = this.exigirDesafio(b); if (e) return e; return ok({}); }
    if (c === '/api/v1/config/instalacao/copias' && metodo === 'GET') return ok({ copias: [{ id: 'cp1', em: iso(t - 3 * 3600), tamanho: 1.2e9, estado: 'verificada', checksum: 'sha256:ab12' }, ...(this.copiaNova ? [{ id: this.copiaNova, em: iso(t), tamanho: 1.3e9, estado: 'verificada', checksum: 'sha256:cd34' }] : [])] });
    if (c === '/api/v1/config/backup' && metodo === 'GET') return ok({ configurado: true, config: { endpoint_url: 'https://r2.teste', bucket: 'bkt', prefixo: 'nucleo/', retencao: { diario: 14 } }, horario_cron: '03:00', execucoes: [{ backup_id: 'cp1', tipo: 'agendado', estado: 'concluido', tamanho_cifrado_bytes: 1.2e9, iniciado_em: t - 3 * 3600, concluido_em: t - 3 * 3600 }, ...(this.copiaNova ? [{ backup_id: this.copiaNova, tipo: 'manual', estado: 'concluido', tamanho_cifrado_bytes: 1.3e9, iniciado_em: t, concluido_em: t }] : [])] });
    if (c === '/api/v1/config/backup' && metodo === 'PUT') { const e = this.exigirDesafio(b); if (e) return e; return ok({ config: { bucket: b.bucket }, horario_cron: b.horario_cron || '0 4 * * *' }); }
    if (c === '/api/v1/config/backup/agora' && metodo === 'POST') { const e = this.exigirDesafio(b); if (e) return e; this.copiaNova = `cp${this.seq++}`; return ok({ backup_id: this.copiaNova, estado: 'rodando' }, 202); }
    if (c === '/api/v1/config/instalacao/copias' && metodo === 'POST') { this.copiaNova = `cp${this.seq++}`; return ok({ copia_id: this.copiaNova, estado: 'fazendo' }, 202); }
    if (/^\/api\/v1\/config\/instalacao\/(transicao|restaurar|exportar)$/.test(c)) { const e = this.exigirDesafio(b); if (e) return e; return ok({ transicao_id: 'tr1', estado: 'em_andamento' }, 202); }
    if (c === '/api/v1/config/instalacao' && metodo === 'DELETE') { const e = this.exigirDesafio(b); if (e) return e; return b.nome_organizacao === 'Nerd Teste' ? ok({}, 202) : erro(422, 'instalacao.nome', 'Nome errado.'); }
    if (c === '/api/v1/config/atualizacoes' && metodo === 'GET') return ok({ instalada: '0.9.0', disponivel: '0.10.0', canal: 'estavel', mudancas: ['Telas N4', 'Rede da base'], anterior_integra: true, anterior: '0.8.4', maquinas: [{ no_id: 'no-estacao', maquina: 'VPS', versao: '0.9.0', sincronizada: true }, { no_id: 'no-pc', maquina: 'PC', versao: '0.8.4', sincronizada: false }], em_curso: this.atualizacao });
    if (c === '/api/v1/config/atualizacoes/verificar' && metodo === 'POST') {
      const extras = Object.keys(b || {});
      if (extras.length > 0) return erro(400, 'pedido.invalido', `JSON inválido: unknown field \`${extras[0]}\`, there are no fields`);
      return ok({ ok: true, ha_atualizacao: true, disponivel: { versao: '0.10.0', canal: 'estavel' }, verificado_em: t });
    }
    if (c === '/api/v1/config/atualizacoes/aplicar' && metodo === 'POST') return ok({ ok: true, iniciada: false, modo: 'manual', versao_atual: '0.9.0', versao_alvo: '0.10.0', detalhe: 'Pedido de atualização validado e auditado.' });
    if (c === '/api/v1/config/atualizacoes/voltar' && metodo === 'POST') { const e = this.exigirDesafio(b); if (e) return e; return ok({ estado: 'em_andamento' }, 202); }
    if (c === '/api/v1/ajuda/sugestoes' && metodo === 'GET') return ok({ sugestoes: [{ id: 'sg1', texto: 'Modo escuro automático', votos: 3, votei: false }] });
    if (c === '/api/v1/ajuda/sugestoes' && metodo === 'POST') return ok({}, 201);
    if (c === '/api/v1/ajuda/relatos' && metodo === 'POST') { this.relatos.push(b); return ok({ id: `rl${this.seq++}` }, 201); }

    // ------------------------------------------------------------------- Apps, Publicados, Habilidades
    // Publicados como c4_apps.rs (C4-27..C4-34): tudo por slug; publicado_json sem senha_hash nem a
    // aprovação; quem vê = admin, quem criou ou membro da área (os outros dão 404, sem oráculo); só
    // quem criou ou administra muda; ligar na página (`foto` e `aovivo`), republicar só na cópia, como abaixo.
    if (c === '/api/v1/publicados' && metodo === 'GET') return ok({ publicados: this.publicados.filter((p) => this.podeVerPub(p)).map(pubJson) });
    if (c === '/api/v1/publicados' && metodo === 'POST') {
      // criar_publicado: só `aovivo` ligado; foto/docker/porta 501; área com escrita; origem é pasta da área.
      if (b.modo !== 'aovivo') return erro(501, 'servidor.nao_ligado', `O modo ${b.modo} ainda não está ligado no núcleo.`);
      if (b.porta_local !== undefined || b.hibernar_inativo !== undefined) return erro(400, 'pedido.invalido', 'porta_local e hibernar_inativo só valem nos modos docker e porta.');
      const slug = String(b.slug).trim().toLowerCase();
      if (!slugPubValido(slug)) return erro(400, 'pedido.invalido', 'Slug inválido.');
      const area = this.areasMembros.get(b.area_id);
      const papel = area && (area.membros.find((x) => x.pessoa === this.eu.pessoa) || {}).papel_area;
      if (!area || (!this.ehAdmin() && !papel)) return erro(404, 'recurso.nao_encontrado', 'Área não encontrada.');
      if (area.arquivada) return erro(409, 'recurso.conflito', 'Esta área está arquivada.');
      if (!this.ehAdmin() && papel === 'somente_leitura') return erro(403, 'acesso.proibido', 'Acesso somente leitura nesta área.');
      const origem = String(b.origem_rel).trim();
      if (!this.origensPub.has(`${b.area_id}/${origem}`)) return erro(400, 'publicado.origem_invalida', 'A pasta de origem não existe nesta área.');
      const vis = b.visibilidade || 'time';
      if (vis === 'senha' && b.senha === undefined) return erro(400, 'publicado.senha_invalida', 'Visibilidade senha exige senha.');
      if (vis !== 'senha' && b.senha !== undefined) return erro(400, 'pedido.invalido', 'senha só vale com visibilidade senha.');
      if (b.senha !== undefined && !senhaPubValida(b.senha)) return erro(400, 'publicado.senha_invalida', 'A senha precisa ter de 8 a 256 caracteres, sem controle.');
      if (this.publicados.some((x) => x.slug === slug)) return erro(409, 'publicado.colisao_slug', 'Slug já em uso.');
      // validar_origem_aovivo (C4-27.3): `["*"]` é a pasta inteira e vale sozinho; o resto, nomes relativos
      // sem oculto, `..` nem manifesto.
      const perm = b.arquivos_permitidos === undefined ? [] : b.arquivos_permitidos;
      if (!Array.isArray(perm) || perm.some((x) => typeof x !== 'string')) return erro(400, 'pedido.invalido', 'arquivos_permitidos é uma lista de textos.');
      if (perm.includes('*') && perm.length > 1) return erro(400, 'publicado.origem_invalida', 'Em arquivos_permitidos, "*" (pasta inteira) vale sozinho.');
      if (perm.some((x) => x !== '*' && (!x || x.startsWith('/') || x.split('/').some((y) => !y || y === '..' || y.startsWith('.'))))) return erro(400, 'publicado.origem_invalida', 'Entrada inválida ou oculta em arquivos_permitidos.');
      const textoRuim = (v) => /[\p{Cc}\p{Cf}\u2028\u2029\u034F\u115F\u1160\u3164\uFFA0]/u.test(v);
      const titulo = String(b.titulo).trim();
      const descricao = String(b.descricao || '').trim();
      if (!titulo || [...titulo].length > 80 || textoRuim(titulo)) return erro(400, 'publicado.texto_invalido', 'titulo deve ter de 1 a 80 caracteres, sem caractere de controle ou invisível.');
      if ([...descricao].length > 300 || textoRuim(descricao)) return erro(400, 'publicado.texto_invalido', 'descricao deve ter até 300 caracteres, sem caractere de controle ou invisível.');
      const p = novoPub({ slug, titulo, descricao, area_id: b.area_id, origem_rel: origem, arquivos_permitidos: [...perm], visibilidade: vis, criado_por: this.eu.pessoa, etag: `p${this.seq++}`, n: this.seq++ });
      p._senha = b.senha !== undefined;
      this.publicados.unshift(p);
      this.criadosPub.push(b);
      return ok({ publicado: pubJson(p), pendente_liberacao: p.pendente_liberacao }, 201);
    }
    // ligar_publicado / republicar_publicado (c4_apps.rs, C4-34/C4:469): ligar na página (`foto` e
    // `aovivo`); republicar só na cópia (`aovivo` dá 422 republicar_so_foto); docker/porta 501
    // modo_exige_ajudante, tudo antes da prova. Ordem: quem pode mudar, modo, etag_base, escrita na área
    // (ligar: só quem não administra; republicar: sempre), Nível 3 `publicados.ligar` ao religar o que
    // fica exposto. Pedir o estado em que já está: 200 `mudou: false`, sem trocar o etag.
    if ((m = /^\/api\/v1\/publicados\/([^/]+)\/(ligar|republicar)$/.exec(c)) && metodo === 'POST') {
      const slug = decodeURIComponent(m[1]);
      const ligar = m[2] === 'ligar';
      const p = this.pubMutavel(slug); if (p.erro) return p.erro;
      if (p.modo === 'aovivo' && !ligar) return erro(422, 'publicado.republicar_so_foto', 'Página ao vivo acompanha a pasta; não há cópia para republicar.');
      if (p.modo !== 'foto' && p.modo !== 'aovivo') {
        return erro(501, 'servidor.nao_ligado', `${ligar ? 'Ligar ou desligar' : 'Republicar'} programa ou serviço ainda não está ligado no núcleo.`, { motivo: 'publicado.modo_exige_ajudante', explicacao: 'Programa e serviço têm processo; isto depende do ajudante do sistema, que o núcleo ainda não tem.' });
      }
      if (b.etag_base !== p.etag) return erro(409, 'publicado.etag_conflito', 'O publicado mudou desde a última leitura; leia de novo.', { etag_atual: p.etag });
      if (!ligar || (b.ligado && !this.ehAdmin())) {
        const area = this.areasMembros.get(p.area_id);
        const papel = area && (area.membros.find((x) => x.pessoa === this.eu.pessoa) || {}).papel_area;
        if (!area || !papel) return erro(403, 'acesso.proibido', 'Sem acesso a esta área.');
        if (papel === 'somente_leitura') return erro(403, 'acesso.proibido', 'Acesso somente leitura nesta área.');
      }
      if (!ligar) {
        p.origem_alterada = false;
        p._fotoN = (p._fotoN || 0) + 1;
        p.etag = `p${this.seq++}`;
        p.atualizado_em = new Date().toISOString();
        this.republicadosPub = [...(this.republicadosPub || []), { slug, corpo: { ...b } }];
        return ok({ publicado: pubJson(p), pendente_liberacao: p.pendente_liberacao, foto: { itens: 3, tamanho_bytes: 4096, ignorados: 0 } });
      }
      const expoe = p.visibilidade === 'publico' || !!p.dominio_proprio;
      if (b.ligado && ['desligado', 'hibernado'].includes(p.estado) && expoe) {
        const e = this.exigirDesafio(b, { acao: 'publicados.ligar', alvo: { publicado: slug }, tipo: 'nivel3' }); if (e) return e;
      }
      this.ligadosPub = [...(this.ligadosPub || []), { slug, corpo: { ...b } }];
      if ((p.estado === 'ativo' && b.ligado) || (p.estado === 'desligado' && !b.ligado)) return ok({ publicado: pubJson(p), mudou: false, pendente_liberacao: p.pendente_liberacao });
      if (!['ativo', 'desligado', 'hibernado'].includes(p.estado)) return erro(409, 'publicado.estado_invalido', 'Publicado neste estado não liga nem desliga por aqui.');
      p.estado = b.ligado ? 'ativo' : 'desligado';
      p.etag = `p${this.seq++}`;
      p.atualizado_em = new Date().toISOString();
      return ok({ publicado: pubJson(p), mudou: true, pendente_liberacao: p.pendente_liberacao });
    }
    // liberar_publicado (c4_apps.rs, C4-30/PUB-15): admin pessoa; CorpoLiberar (deny_unknown_fields);
    // hash de 64 hex; 404; Nível 3 `publicados.liberar` { publicado, config_hash_sha256 }; 409
    // publicado.hash_divergente se a configuração mudou depois da leitura.
    if ((m = /^\/api\/v1\/publicados\/([^/]+)\/liberar$/.exec(c)) && metodo === 'POST') {
      if (!this.ehAdmin()) return erro(403, 'acesso.proibido', 'Só administrador.');
      const sobra = Object.keys(b).filter((k) => !['config_hash_sha256', 'desafio_id'].includes(k));
      if (sobra.length || typeof b.config_hash_sha256 !== 'string') return erro(400, 'pedido.invalido', 'JSON inválido.');
      if (!/^[0-9a-f]{64}$/.test(b.config_hash_sha256)) return erro(400, 'pedido.invalido', 'config_hash_sha256 precisa ter 64 hex minúsculos.');
      const slug = decodeURIComponent(m[1]);
      const p = this.publicados.find((x) => x.slug === slug);
      if (!p) return erro(404, 'recurso.nao_encontrado', 'Publicado não encontrado.');
      const e = this.exigirDesafio(b, { acao: 'publicados.liberar', alvo: { publicado: slug, config_hash_sha256: b.config_hash_sha256 }, tipo: 'nivel3' }); if (e) return e;
      if (this.mudarConfigAntesDeLiberar) { this.mudarConfigAntesDeLiberar = false; p.config_hash_sha256 = hashConfig(p.slug, p.visibilidade, this.seq++); }
      if (b.config_hash_sha256 !== p.config_hash_sha256) return erro(409, 'publicado.hash_divergente', 'Configuração do publicado alterada concorrentemente durante a liberação PUB-15.');
      p._aprov = p.config_hash_sha256;
      recalcPub(p);
      this.liberacoes = (this.liberacoes || 0) + 1;
      return ok({ publicado: pubJson(p), pendente_liberacao: false });
    }
    if ((m = /^\/api\/v1\/publicados\/([^/]+)\/dominio$/.exec(c)) && (metodo === 'PUT' || metodo === 'DELETE')) {
      // definir/remover_dominio_publicado (C4-31): Nível 3 se veio desafio_id ou se não é o dono;
      // com Nível 3 a aprovação fica gravada, sem ele a exposição fica pendente de liberar.
      const slug = decodeURIComponent(m[1]);
      let dominio = null;
      if (metodo === 'PUT') {
        dominio = String(b.dominio).trim().replace(/\.$/, '').toLowerCase();
        if (dominio.length < 4 || dominio.length > 253) return erro(400, 'pedido.invalido', 'Domínio inválido.');
      }
      const p = this.pubMutavel(slug); if (p.erro) return p.erro;
      if (metodo === 'DELETE' && !p.dominio_proprio) return erro(404, 'recurso.nao_encontrado', 'Este publicado não tem domínio próprio.');
      const n3 = !!b.desafio_id || p.criado_por !== this.eu.pessoa;
      if (n3) {
        const e = this.exigirDesafio(b, dominio ? { acao: 'publicados.dominio.definir', alvo: { publicado: slug, dominio }, tipo: 'nivel3' } : { acao: 'publicados.dominio.remover', alvo: { publicado: slug }, tipo: 'nivel3' });
        if (e) return e;
      }
      if (dominio && !/^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(dominio)) return erro(400, 'publicado.dominio_invalido', 'Domínio inválido.');
      if (dominio && this.publicados.some((x) => x !== p && x.dominio_proprio === dominio)) return erro(409, 'publicado.dominio_em_uso', 'Domínio já usado por outro publicado.');
      if (b.etag_base !== p.etag) return erro(409, 'publicado.etag_conflito', 'ETag desatualizado: o publicado foi modificado concorrentemente.');
      p.dominio_proprio = dominio;
      p.dominio_tls_estado = dominio ? 'pendente_dns' : 'nenhum';
      p.config_hash_sha256 = hashConfig(p.slug, `${p.visibilidade}|${dominio}`, this.seq++);
      p._aprov = n3 ? p.config_hash_sha256 : null;
      p.etag = `p${this.seq++}`;
      recalcPub(p);
      return ok({ publicado: pubJson(p), pendente_liberacao: p.pendente_liberacao });
    }
    if ((m = /^\/api\/v1\/publicados\/([^/]+)$/.exec(c)) && (metodo === 'PATCH' || metodo === 'DELETE')) {
      const slug = decodeURIComponent(m[1]);
      if (metodo === 'DELETE') {
        // remover_publicado (C4-34): confirmar_slug; docker/porta 501; Nível 3 se público ou com domínio.
        if (String(b.confirmar_slug).trim().toLowerCase() !== slug) return erro(400, 'publicado.confirmacao_divergente', 'confirmar_slug não confere com o publicado.');
        const p = this.pubMutavel(slug); if (p.erro) return p.erro;
        if (p.modo === 'docker' || p.modo === 'porta') return erro(501, 'servidor.nao_ligado', 'Remover publicado docker ou porta (desligar o processo pelo ajudante) ainda não está ligado no núcleo.');
        if (b.apagar_volume === true) return erro(400, 'pedido.invalido', 'apagar_volume só vale no modo docker.');
        if (p.visibilidade === 'publico' || p.dominio_proprio) { const e = this.exigirDesafio(b, { acao: 'publicados.remover', alvo: { publicado: slug }, tipo: 'nivel3' }); if (e) return e; }
        this.publicados = this.publicados.filter((x) => x !== p);
        return ok({ slug, removido: true });
      }
      // alterar_publicado (c4_apps.rs): CorpoAlterarPublicado sem desafio_id e sem Nível 3 (o esquema já
      // recusou campo a mais); dono ou admin; porta/hibernação 501; título/descrição (A3) validados como o
      // validar_textos_publicado; etag_base em CAS (409 publicado.etag_conflito); modo porta exposto pede
      // confirmar_servico_proprio_ou_publico (422). Nada é gravado se algum desses recusar.
      const p = this.pubMutavel(slug); if (p.erro) return p.erro;
      if (b.porta_local !== undefined || b.hibernar_inativo !== undefined) return erro(501, 'servidor.nao_ligado', 'Trocar porta ou hibernação do publicado ainda não está ligado no núcleo.');
      if (b.senha !== undefined && !senhaPubValida(b.senha)) return erro(400, 'publicado.senha_invalida', 'A senha precisa ter de 8 a 256 caracteres, sem controle.');
      const textoRuim = (v) => /[\p{Cc}\p{Cf}\u2028\u2029\u034F\u115F\u1160\u3164\uFFA0]/u.test(v);
      const titulo = b.titulo === undefined ? undefined : String(b.titulo).trim();
      const descricao = b.descricao === undefined ? undefined : String(b.descricao).trim();
      if (titulo !== undefined && (!titulo || [...titulo].length > 80 || textoRuim(titulo))) return erro(400, 'publicado.texto_invalido', 'titulo deve ter de 1 a 80 caracteres, sem caractere de controle ou invisível.');
      if (descricao !== undefined && ([...descricao].length > 300 || textoRuim(descricao))) return erro(400, 'publicado.texto_invalido', 'descricao deve ter até 300 caracteres, sem caractere de controle ou invisível.');
      if (b.etag_base !== p.etag) return erro(409, 'publicado.etag_conflito', 'ETag desatualizado: o publicado foi modificado concorrentemente.');
      const vis = b.visibilidade || p.visibilidade;
      if (vis === 'senha' && !p._senha && b.senha === undefined) return erro(400, 'publicado.senha_invalida', 'Publicado com visibilidade senha exige senha_hash.');
      if (p.modo === 'porta' && vis !== 'time' && b.confirmar_servico_proprio_ou_publico !== true) {
        return erro(422, 'publicado.confirmacao_servico_obrigatoria', 'Modo porta exposto externamente exige confirmar_servico_proprio_ou_publico = true.');
      }
      if (titulo !== undefined) p.titulo = titulo;
      if (descricao !== undefined) p.descricao = descricao;
      if (b.senha !== undefined) { p._senha = true; p._versaoSenha = (p._versaoSenha || 0) + 1; }
      p.visibilidade = vis;
      p.config_hash_sha256 = hashConfig(p.slug, `${vis}|${p.dominio_proprio}|${p._versaoSenha || 0}`, 0);
      p.etag = `p${this.seq++}`;
      recalcPub(p);
      this.alteracoesPub.push({ slug, corpo: { ...b, senha: b.senha === undefined ? undefined : '•' } });
      return ok({ publicado: pubJson(p), pendente_liberacao: p.pendente_liberacao });
    }
    if (c === '/api/v1/habilidades' && metodo === 'GET') return ok({ habilidades: this.habilidades, politica: { pastas_permitidas: ['projetos/'] } });
    if ((m = /^\/api\/v1\/habilidades\/([^/]+)\/roteiro$/.exec(c)) && metodo === 'GET') return ok({ id: m[1], skill_md: '# Roteiro\n\nPasso 1.‮oculto', roteiro: '# Roteiro\n\nPasso 1.‮oculto', habilidade: { ...this.habilidades.find((x) => x.id === m[1]), roteiro: '# Roteiro\n\nPasso 1.‮oculto' } });
    if ((m = /^\/api\/v1\/habilidades\/([^/]+)$/.exec(c)) && metodo === 'GET') return ok({ habilidade: { ...this.habilidades.find((x) => x.id === m[1]), roteiro: '# Roteiro\n\nPasso 1.‮oculto' } });
    if ((m = /^\/api\/v1\/habilidades\/([^/]+)$/.exec(c)) && metodo === 'PATCH') { const x = this.habilidades.find((y) => y.id === m[1]); if (x && b.ligada !== undefined) x.ligada = b.ligada; return ok({}); }
    if (c === '/api/v1/habilidades/inspecionar') return ok({ inspecao_id: 'ins1', manifesto: { nome: 'nova', descricao: 'Habilidade de terceiro' }, capacidades: ['ler arquivos'], alertas: ['Roda script'], arquivos: ['SKILL.md', 'run.sh'] });
    if (c === '/api/v1/habilidades/instalar') { if (b.escopo === 'equipe' && !this.ehAdmin()) return erro(403, 'papel.admin', 'Equipe só administrador.'); return ok({ id: `hb${this.seq++}` }, 201); }
    // c4_apps.rs (main 0ecf891): publicar, chaves (gravar/remover), apagar/preparar e DELETE gastam o Nível 3 e
    // respondem 501 `servidor.nao_ligado` (nivel3_e_nao_ligado, sem ajudante). Parar e acessos têm efeito.
    const naoLigado = (acao, alvo) => {
      const e = this.exigirDesafio(b, { acao, alvo, tipo: 'nivel3' }); if (e) return e;
      return erro(501, 'servidor.nao_ligado', `${acao} ainda não está ligado no núcleo.`, { acao });
    };
    if ((m = /^\/api\/v1\/apps\/([^/]+)\/chaves$/.exec(c))) {
      if (metodo === 'GET') return ok({ chaves: [{ nome: 'API_TOKEN', sufixo_mascarado: '••••ffee', atualizada_em: iso(t - 86400) }] });
      return naoLigado('apps.chaves.gravar', { app: decodeURIComponent(m[1]), nome: b.nome });
    }
    if ((m = /^\/api\/v1\/apps\/([^/]+)\/chaves\/([^/]+)$/.exec(c)) && metodo === 'DELETE') return naoLigado('apps.chaves.remover', { app: decodeURIComponent(m[1]), nome: decodeURIComponent(m[2]) });
    if ((m = /^\/api\/v1\/apps\/([^/]+)\/apagar\/preparar$/.exec(c)) && metodo === 'POST') return naoLigado('apps.apagar.preparar', { app: decodeURIComponent(m[1]), apagar_dados: b.apagar_dados });
    if ((m = /^\/api\/v1\/apps\/([^/]+)$/.exec(c)) && metodo === 'DELETE') return naoLigado('apps.apagar', { app: decodeURIComponent(m[1]), apagar_dados: b.apagar_dados });
    if ((m = /^\/api\/v1\/apps\/([^/]+)\/publicar$/.exec(c)) && metodo === 'POST') return naoLigado('apps.publicar', { app: decodeURIComponent(m[1]) });
    // efeito_parar: Nível 3 `apps.parar` com alvo `{ app }` (CorpoNivel3: só desafio_id).
    if ((m = /^\/api\/v1\/apps\/([^/]+)\/parar$/.exec(c)) && metodo === 'POST') {
      const app = decodeURIComponent(m[1]);
      if (Object.keys(b).some((k) => k !== 'desafio_id')) return erro(400, 'requisicao.invalida', 'Campo desconhecido.');
      const e = this.exigirDesafio(b, { acao: 'apps.parar', alvo: { app }, tipo: 'nivel3' }); if (e) return e;
      this.appParado = app;
      return ok({ slug: app, estado: 'parado', sessoes_revogadas: 0, bilhetes_revogados: 0, unidade: 'sem_ajudante' });
    }
    // definir_acessos_app: CorpoAcessos; acesso_padrao/palco_liberado → 501; pessoas 1..200 sem repetir;
    // Nível 3 `apps.acessos` com alvo `{ app, pessoas:[{pessoa, papel_app, papel_custom}] }`.
    if ((m = /^\/api\/v1\/apps\/([^/]+)\/acessos$/.exec(c)) && metodo === 'PUT') {
      const app = decodeURIComponent(m[1]);
      if (b.acesso_padrao !== undefined || b.palco_liberado !== undefined) return erro(501, 'servidor.nao_ligado', 'Trocar acesso_padrao ou palco_liberado do app ainda não está ligado no núcleo.');
      const ps = Array.isArray(b.pessoas) ? b.pessoas : [];
      if (!ps.length || ps.length > 200 || new Set(ps.map((x) => x.pessoa)).size !== ps.length) return erro(400, 'requisicao.invalida', 'pessoas precisa ter de 1 a 200 itens.');
      const alvo = { app, pessoas: ps.map((x) => ({ pessoa: x.pessoa, papel_app: x.papel_app, papel_custom: x.papel_custom === undefined ? null : x.papel_custom })) };
      const e = this.exigirDesafio(b, { acao: 'apps.acessos', alvo, tipo: 'nivel3' }); if (e) return e;
      this.acessosApp = alvo;
      return ok({ slug: app, pessoas: alvo.pessoas.map((x) => ({ ...x, sessoes_revogadas: 0, bilhetes_revogados: 0 })) });
    }
    if (c === '/api/v1/biblioteca' && metodo === 'GET') {
      return ok({
        ok: true,
        apps: [
          { slug: 'bot-ofertas', nome: 'Bot Ofertas', categoria: 'app', resumo: 'Painel isolado de ofertas.', repo: 'https://github.com/CorpPane/app-bot-ofertas', revisao_ia_obrigatoria: true },
        ],
        plugins: [
          { slug: 'plugin-tema', nome: 'Plugin Tema', categoria: 'plugin', resumo: 'Ajuste direto do portal.', repo: 'https://github.com/CorpPane/plugin-tema', revisao_ia_obrigatoria: true },
        ],
      });
    }
    if (/^\/api\/v1\/apps\/[^/]+\/icone$/.test(c) && metodo === 'GET') return erro(404, 'icone.nao_encontrado', 'Ícone não encontrado.');
    if (/^\/api\/v1\/apps\/[^/]+\/registros$/.test(c)) return ok({ texto: 'iniciou\nouvindo 127.0.0.1:20000​\n' });

    // ------------------------------------------------------------------- Conexões
    if (c === '/api/v1/conexoes/conectores' && metodo === 'GET') return ok({ conectores: [{ id: 'gh', nome: 'GitHub', estado: this.estadoConector || 'ligado', escopo: 'equipe', permissoes: { dev: 'leitura_escrita', 'front-ui': 'leitura' }, chave_nome: 'GITHUB_TOKEN', etag: 'g1' }], funcionarios: ['dev', 'front-ui'] });
    if (c === '/api/v1/conexoes/conectores/usos') return ok({ usos: [{ hora: iso(t - 60), agente: 'dev', conector: 'GitHub', acao: 'listar PRs', resultado: 'ok' }] });
    // c7_conectores.rs (A1): listar_pedidos e responder_pedido.
    if (c === '/api/v1/conexoes/conectores/pedidos' && metodo === 'GET') {
      if (this.eu.tipo_ator !== 'pessoa') return erro(403, 'acesso.somente_pessoa', 'Só uma pessoa vê pedidos de conector.');
      if (this.eu.escopo_acesso === 'so_apps') return erro(403, 'acesso.somente_apps', 'Conta só de apps.');
      return ok({ pedidos: this.pedidosConector.map((p) => ({ ...p })) });
    }
    if ((m = /^\/api\/v1\/conexoes\/conectores\/pedidos\/([^/]+)\/responder$/.exec(c)) && metodo === 'POST') {
      if (this.eu.tipo_ator !== 'pessoa') return erro(403, 'acesso.somente_pessoa', 'Só uma pessoa responde.');
      if (this.eu.escopo_acesso === 'so_apps') return erro(403, 'acesso.somente_apps', 'Conta só de apps.');
      const id = decodeURIComponent(m[1]);
      if (!/^[1-9][0-9]{0,17}$/.test(id)) return erro(404, 'conector.pedido_nao_encontrado', 'Pedido não encontrado.');
      // ler_corpo: `quem` → 422; campo desconhecido, decisão fora do enum, resumo vazio ou longo → 400.
      if ('quem' in b) return erro(422, 'contrato.campo_proibido', "Quem responde vem da sessão: o corpo não leva 'quem'.");
      if (Object.keys(b).some((k) => !['decisao', 'resumo', 'pedido_id', 'motivo'].includes(k))) return erro(400, 'pedido.invalido', 'Corpo inválido.');
      if (!['permitir', 'negar'].includes(b.decisao) || typeof b.resumo !== 'string' || !b.resumo || [...b.resumo].length > 1024) return erro(400, 'pedido.invalido', 'Corpo inválido.');
      if (b.pedido_id !== undefined && String(b.pedido_id) !== id) return erro(400, 'pedido.invalido', 'O pedido_id do corpo não é o do caminho.');
      if (b.motivo !== undefined && (b.decisao !== 'negar' || [...String(b.motivo)].length > 500 || /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/.test(String(b.motivo)))) return erro(400, 'pedido.invalido', "Motivo só com 'negar', até 500 caracteres e sem caracteres de controle.");
      // conferir_pedido: existe e é meu (404), área com escrita (403), pendente (409), resumo exato (409).
      const p = this.pedidosConector.find((x) => x.pedido_id === id);
      if (!p) return erro(this.decisoesConector.some((x) => x.pedido_id === id) ? 409 : 404, this.decisoesConector.some((x) => x.pedido_id === id) ? 'conector.pedido_ja_decidido' : 'conector.pedido_nao_encontrado', 'Pedido não encontrado ou já decidido.');
      if (p.pode_responder === false) return erro(403, 'acesso.somente_leitura', 'Na área deste pedido tu só lê: quem escreve nela é que responde.');
      if (p.resumo !== b.resumo) return erro(409, 'conector.resumo_divergente', 'O pedido não é mais o que a tela mostrou: recarregue e confira antes de responder.');
      this.pedidosConector = this.pedidosConector.filter((x) => x !== p);
      const estadoFinal = b.decisao === 'permitir' ? 'feito' : 'negado';
      this.decisoesConector.push({ pedido_id: id, decisao: b.decisao, motivo: b.motivo, estado: estadoFinal });
      return ok({ pedido: { pedido_id: id, decisao: b.decisao, estado: estadoFinal, entregue: true } });
    }
    if (c === '/api/v1/conexoes/integracoes' && metodo === 'GET') return ok({ integracoes: [{ id: 'mcp1', nome: 'Docs', tipo: 'endereco', alvo: 'https://docs.mcp.teste', escopo: 'equipe', ligada: true, estado: 'ligado', ferramentas: [{ nome: 'buscar', ligada: true }], etag: 'i1' }] });
    // resolver_ajuda (c7_conexoes.rs): CorpoResolver {acao: devolver|recusar, recado?}; repetir a mesma decisão = 200 repetido.
    if ((m = /^\/api\/v1\/conexoes\/navegadores\/ajudas\/([^/]+)\/resolver$/.exec(c)) && metodo === 'POST') {
      if (Object.keys(b).some((k) => !['acao', 'recado'].includes(k)) || !['devolver', 'recusar'].includes(b.acao)) return erro(400, 'pedido.invalido', 'Corpo inválido.');
      if (b.recado !== undefined && Buffer.byteLength(String(b.recado).trim()) > 500) return erro(400, 'pedido.invalido', 'recado_pessoa excede 500 bytes UTF-8.');
      const a = this.ajudas.find((x) => x.id === decodeURIComponent(m[1]));
      if (!a) return erro(404, 'navegador.ajuda_nao_encontrada', 'Pedido de ajuda não encontrado.');
      const alvo = b.acao === 'recusar' ? 'recusada' : 'devolvida';
      if (!['aberta', 'assumida'].includes(a.estado)) return a.estado === alvo ? ok({ repetido: true, ajuda: { ...a } }) : erro(409, 'navegador.ajuda_ja_encerrada', 'Pedido já encerrado.');
      a.estado = alvo;
      a.resolvido_em = t;
      return ok({ ajuda: { ...a } });
    }
    // c7_conexoes.rs `listar` (:886-888): só ajudas abertas e sessões ativas; extensão e nuvem têm GET próprio.
    if (c === '/api/v1/conexoes/navegadores' && metodo === 'GET') {
      const sessoes = this.sessoesNav.filter((x) => x.estado === 'ativa');
      const ajudas = this.ajudas.filter((a) => a.estado === 'aberta');
      return ok({ perfis: this.perfisNav.map((x) => ({ ...x })), sessoes: sessoes.map((x) => ({ ...x })), ajudas: ajudas.map((a) => ({ ...a })), contadores: { ajudas_abertas: ajudas.length, consentimentos_pendentes: 0, sessoes_cdp_ativas: sessoes.length }, cotas: { max_ligados: 3, max_abas: 8 } });
    }
    // : c7_extensao.rs. Extensão: só as sessões da própria pessoa (aqui todas são da Ana).
    if (c === '/api/v1/conexoes/navegadores/extensao/sessoes' && metodo === 'GET') return ok({ sessoes: this.sessoesExtensao.map((x) => ({ ...x, allowlist_transfer: [...x.allowlist_transfer] })) });
    if ((m = /^\/api\/v1\/conexoes\/navegadores\/extensao\/sessoes\/([^/]+)(\/revogar)?$/.exec(c))) return this.mudarSessaoExtensao(decodeURIComponent(m[1]), m[2] ? 'revogar' : metodo, b);
    if (c === '/api/v1/conexoes/navegadores/extensao/pareamentos' && metodo === 'POST') return this.criarPareamentoExtensao(b);
    if (c === '/api/v1/conexoes/navegadores/nuvem/sessoes' && metodo === 'GET') return ok({ sessoes: this.sessoesNuvem.map((x) => ({ ...x })) });
    // abrir_sessao_nuvem: confere e para em 501 (ponte).
    if (c === '/api/v1/conexoes/navegadores/nuvem/sessoes' && metodo === 'POST') return erro(501, 'servidor.nao_ligado', 'A ponte do navegador não está ligada.');
    if ((m = /^\/api\/v1\/conexoes\/navegadores\/nuvem\/sessoes\/([^/]+)$/.exec(c)) && metodo === 'DELETE') {
      const id = /^\d{1,19}$/.test(m[1]) ? Number(m[1]) : NaN;
      if (!Number.isFinite(id)) return erro(400, 'contrato.campo_invalido', 'id inválido.');
      const s = this.sessoesNuvem.find((x) => x.id === id);
      if (!s) return erro(404, 'recurso.nao_encontrado', 'Sessão de nuvem não encontrada.');
      if (['ativa', 'rodando'].includes(s.estado)) { const em = Date.now(); s.estado = s.tipo === 'tarefa' ? 'cancelada' : 'encerrada'; s.ajuda_motivo = ''; s.ajuda_em = null; s.atualizado_em = em; s.encerrada_em = em; }
      return ok({ sessao: { ...s } });
    }
    // listar_chaves_nuvem: `exigir_admin`; nunca segredo, impressão nem fim.
    if (c === '/api/v1/conexoes/navegadores/nuvem/chaves' && metodo === 'GET') return this.ehAdmin() ? ok({ chaves: this.chavesNuvem.map((x) => ({ ...x })) }) : erro(403, 'papel.admin', 'Só administrador.');
    if ((m = /^\/api\/v1\/conexoes\/navegadores\/perfis\/([^/]+)$/.exec(c)) && metodo === 'DELETE') {
      const pf = this.perfisNav.find((x) => x.id === decodeURIComponent(m[1]));
      if (!pf) return erro(404, 'recurso.nao_encontrado', 'Perfil não encontrado.');
      this.perfisNav = this.perfisNav.filter((x) => x !== pf);
      for (const x of this.sessoesNav) if (x.perfil_id === pf.id) x.estado = 'encerrada';
      return ok({ ok: true });
    }
    if ((m = /^\/api\/v1\/conexoes\/navegadores\/([^/]+)\/sessoes$/.exec(c)) && metodo === 'POST') return this.abrirSessaoNav(decodeURIComponent(m[1]), b);
    if ((m = /^\/api\/v1\/conexoes\/navegadores\/([^/]+)\/sessoes\/([^/]+)\/(assumir|devolver|fluxo|entrada|captura)$/.exec(c))) return this.acaoSessaoNav(decodeURIComponent(m[1]), decodeURIComponent(m[2]), m[3], b);
    // importar cookies: confere e dá 501 (a aplicação é da ponte).
    if (/^\/api\/v1\/conexoes\/navegadores\/[^/]+\/cookies\/importar$/.test(c)) return erro(501, 'servidor.nao_ligado', 'A ponte do navegador não está ligada.');
    if (c === '/api/v1/conexoes/chaves' && metodo === 'GET') return ok({ chaves: this.chaves });
    if (c === '/api/v1/conexoes/chaves/pedidos') return ok({ pedidos: this.pedidosChave });
    // listar_cofres_visiveis: cofre pessoal só aparece para o dono.
    if (c === '/api/v1/conexoes/cofres' && metodo === 'GET') {
      const vis = this.cofres.filter((x) => x.escopo !== 'pessoal' || x.dono_pessoa === this.eu.pessoa);
      const mapaPref = this.cofresPreferidos || {};
      const pid = mapaPref[this.eu.pessoa] || null;
      const prefValido = pid && vis.some((x) => x.id === pid) ? pid : null;
      return ok({ cofres: vis, cofre_preferido_id: prefValido });
    }
    if ((m = /^\/api\/v1\/conexoes\/chaves\/pedidos\/([^/]+)\/guardar$/.exec(c))) {
      // CorpoGuardar (deny_unknown_fields): valor?, campos?, cofre_id (alias cofre_destino_id), tipo?, uso?, alvos?, desafio_id.
      if (Object.keys(b).some((k) => !['valor', 'campos', 'cofre_id', 'cofre_destino_id', 'tipo', 'uso', 'alvos', 'desafio_id'].includes(k))) return erro(400, 'requisicao.invalida', 'Campo desconhecido.');
      const p = this.pedidosChave.find((x) => x.id === m[1]);
      if (!p) return erro(404, 'chave.pedido_inexistente', 'Pedido não encontrado.');
      const cofreId = String(b.cofre_id || b.cofre_destino_id || '').trim();
      const cofre = this.cofres.find((x) => x.id === cofreId);
      if (!cofre) return erro(404, 'cofre.inexistente', 'Cofre não encontrado.');
      const temModelo = b.tipo !== undefined || b.uso !== undefined || b.alvos !== undefined;
      const alvosNorm = Array.isArray(b.alvos) ? [...new Set(b.alvos.map((a) => String(a).trim()).filter(Boolean))].sort() : [];
      const alvo = temModelo
        ? { pedido_id: p.id, cofre_id: cofre.id, tipo: b.tipo || 'api', uso: b.uso || 'intermediado', alvos: alvosNorm }
        : { pedido_id: p.id, cofre_id: cofre.id };
      const e = this.exigirDesafio(b, { acao: 'conexoes.chaves.pedidos.guardar', alvo, tipo: (p.app_slug || cofre.escopo !== 'pessoal') ? 'nivel3' : 'titular' }); if (e) return e;
      const camposMapa = b.campos && typeof b.campos === 'object' ? b.campos : {};
      const valEf = String(b.valor || camposMapa.senha || Object.values(camposMapa)[0] || '');
      if (!valEf) return erro(422, 'chave.vazia', 'Valor vazio.');
      const camposMeta = Object.entries(camposMapa).filter(([, v]) => String(v).trim()).map(([k, v]) => ({
        chave: k,
        tipo_valor: String(v).startsWith('pass://') ? 'referencia_externa' : 'secreto_local',
        sufixo_mascarado: `••••${String(v).slice(-4)}`,
      }));
      this.pedidosChave = this.pedidosChave.filter((x) => x.id !== m[1]);
      const ch = chaveMeta({
        id: `ch_${this.seq++}`,
        nome: p.nome,
        escopo: cofre.escopo,
        dono_ou_app_id: cofre.escopo === 'pessoal' ? this.eu.pessoa : '_',
        cofre_id: cofre.id,
        tipo_valor: cofre.provedor === 'proton_pass' && valEf.startsWith('pass://') ? 'referencia_externa' : 'secreto_local',
        sufixo_mascarado: `••••${valEf.slice(-4)}`,
        tipo: temModelo ? (b.tipo || 'api') : 'api',
        uso: temModelo ? (b.uso || 'intermediado') : 'intermediado',
        alvos: temModelo ? alvosNorm : [],
        campos: camposMeta,
        criado_em: t,
        rotacionado_em: t,
        etag: 'n',
      });
      this.chaves.push(ch);
      return ok({ chave: { ...ch } }, 201);
    }
    if (/^\/api\/v1\/conexoes\/chaves\/pedidos\/[^/]+\/dispensar$/.test(c)) return ok({});
    // c5_cofres.rs remover_chave: prova pelo escopo da chave (pessoal → titular, senão Nível 3), alvo `{ chave_id }`.
    if ((m = /^\/api\/v1\/conexoes\/chaves\/([^/]+)$/.exec(c)) && metodo === 'DELETE') {
      if (Object.keys(b).some((k) => k !== 'desafio_id')) return erro(400, 'requisicao.invalida', 'Esta rota só aceita desafio_id.');
      const ch = this.chaves.find((x) => x.id === decodeURIComponent(m[1]));
      if (!ch) return erro(404, 'chave.inexistente', 'Chave não encontrada.');
      const e = this.exigirDesafio(b, { acao: 'conexoes.chaves.remover', alvo: { chave_id: ch.id }, tipo: ch.escopo === 'pessoal' ? 'titular' : 'nivel3' }); if (e) return e;
      this.chaves = this.chaves.filter((x) => x !== ch);
      return ok({});
    }
    // c5_cofres.rs atualizar_chave → trocar_valor_chave: `{ valor, etag_base, desafio_id? }`; um por pedido
    // (valor E cofre_id, ou nenhum, → 400). Escopo não pessoal sem administrador → 403; cofre externo → 501
    // antes da prova; etag velho → 409 `chave.conflito_versao` (CAS antes da prova); depois o desafio.
    if ((m = /^\/api\/v1\/conexoes\/chaves\/([^/]+)$/.exec(c)) && metodo === 'PUT') {
      if (Object.keys(b).some((k) => !['valor', 'cofre_id', 'etag_base', 'ampliar_acesso', 'desafio_id'].includes(k)) || typeof b.etag_base !== 'string') return erro(400, 'pedido.invalido', 'Corpo inválido.');
      if (b.cofre_id !== undefined && b.valor !== undefined) return erro(400, 'pedido.invalido', "Informe 'valor' (trocar) ou 'cofre_id' (mover), um por pedido; 'ampliar_acesso' só no mover.");
      if (b.cofre_id !== undefined) return this.moverChave(decodeURIComponent(m[1]), b);
      if (typeof b.valor !== 'string' || b.ampliar_acesso) return erro(400, 'pedido.invalido', "Informe 'valor' (trocar) ou 'cofre_id' (mover), um por pedido; 'ampliar_acesso' só no mover.");
      if (!b.valor || b.valor.length > 8192) return erro(400, 'chave.valor_invalido', 'Valor inválido.');
      const ch = this.chaves.find((x) => x.id === decodeURIComponent(m[1]));
      if (!ch) return erro(404, 'chave.nao_encontrada', 'Chave não encontrada.');
      if (ch.escopo !== 'pessoal' && !this.ehAdmin()) return erro(403, 'acesso.requer_nivel3_admin', 'Cofres e chaves do time, restritos ou de app só são geridos por administrador com Nível 3.');
      if (ch.tipo_valor === 'referencia_externa') return erro(501, 'servidor.nao_ligado', 'Chave de cofre externo.');
      if (ch.etag !== b.etag_base) return erro(409, 'chave.conflito_versao', 'A chave mudou desde que foi lida.');
      const e = this.exigirDesafio(b, { acao: 'conexoes.chaves.trocar', alvo: { chave_id: ch.id }, tipo: ch.escopo === 'pessoal' ? 'titular' : 'nivel3' }); if (e) return e;
      ch.sufixo_mascarado = `••••${b.valor.slice(-4)}`;
      ch.rotacionado_em = t;
      ch.etag = `${ch.etag}+`;
      this.chavesTrocadas = (this.chavesTrocadas || 0) + 1;
      return ok({ chave: { ...ch } });
    }
    // c5_cofres.rs testar_cofre + editar_cofre + trocar_credencial + preferido + criar_cofre.
    if ((m = /^\/api\/v1\/conexoes\/cofres\/([^/]+)\/testar$/.exec(c)) && metodo === 'POST') {
      const cofre = this.cofres.find((x) => x.id === decodeURIComponent(m[1]));
      if (!cofre) return erro(404, 'cofre.inexistente', 'Cofre não encontrado.');
      return ok({ ok: true, cofre_id: cofre.id, provedor: cofre.provedor, resultado: 'ok', estado: cofre.estado, detalhe: 'Cofre testado.' });
    }
    if ((m = /^\/api\/v1\/conexoes\/cofres\/([^/]+)\/preferido$/.exec(c)) && metodo === 'PUT') {
      if (Object.keys(b).some((k) => k !== 'preferido')) return erro(400, 'requisicao.invalida', 'Campo desconhecido.');
      const id = decodeURIComponent(m[1]);
      const cofre = this.cofres.find((x) => x.id === id && (x.escopo !== 'pessoal' || x.dono_pessoa === this.eu.pessoa));
      if (!cofre) return erro(404, 'cofre.nao_encontrado', 'Cofre não encontrado.');
      this.cofresPreferidos = this.cofresPreferidos || {};
      const pref = b.preferido !== false;
      if (pref) this.cofresPreferidos[this.eu.pessoa] = cofre.id;
      else if (this.cofresPreferidos[this.eu.pessoa] === cofre.id) delete this.cofresPreferidos[this.eu.pessoa];
      return ok({ cofre_preferido_id: this.cofresPreferidos[this.eu.pessoa] || null });
    }
    if ((m = /^\/api\/v1\/conexoes\/cofres\/([^/]+)\/credencial$/.exec(c)) && metodo === 'PUT') {
      if (Object.keys(b).some((k) => !['credencial', 'etag_base', 'desafio_id'].includes(k)) || typeof b.etag_base !== 'string' || !String(b.credencial || '').trim()) {
        return erro(400, 'pedido.invalido', 'Corpo inválido.');
      }
      const id = decodeURIComponent(m[1]);
      const cofre = this.cofres.find((x) => x.id === id && (x.escopo !== 'pessoal' || x.dono_pessoa === this.eu.pessoa));
      if (!cofre) return erro(404, 'cofre.nao_encontrado', 'Cofre não encontrado.');
      if (cofre.provedor === 'local_hkdf') return erro(400, 'cofre.credencial_inesperada', 'Cofre local não tem credencial.');
      if (cofre.etag !== b.etag_base) return erro(409, 'cofre.conflito_versao', 'Cofre alterado.');
      const e = this.exigirDesafio(b, { acao: 'conexoes.cofres.credencial', alvo: { cofre_id: cofre.id }, tipo: cofre.escopo === 'pessoal' ? 'titular' : 'nivel3' }); if (e) return e;
      cofre.etag = `${cofre.etag}+`;
      cofre.estado = 'ativo';
      cofre.ultimo_erro_sanitizado = undefined;
      cofre.atualizado_em = t;
      return ok({ cofre: { ...cofre } });
    }
    if ((m = /^\/api\/v1\/conexoes\/cofres\/([^/]+)$/.exec(c)) && metodo === 'PATCH') {
      const conhecidas = ['nome', 'cofres_visiveis', 'credencial', 'etag_base', 'desafio_id'];
      if (Object.keys(b).some((k) => !conhecidas.includes(k)) || typeof b.etag_base !== 'string') return erro(400, 'pedido.invalido', 'Corpo inválido.');
      const id = decodeURIComponent(m[1]);
      const cofre = this.cofres.find((x) => x.id === id && (x.escopo !== 'pessoal' || x.dono_pessoa === this.eu.pessoa));
      if (!cofre) return erro(404, 'cofre.nao_encontrado', 'Cofre não encontrado.');
      if (b.nome === undefined && b.cofres_visiveis === undefined && b.credencial === undefined) return erro(400, 'pedido.invalido', 'Nada para editar.');
      if (b.credencial !== undefined && cofre.provedor === 'local_hkdf') return erro(400, 'cofre.credencial_inesperada', 'Cofre local não tem credencial.');
      if (cofre.etag !== b.etag_base) return erro(409, 'cofre.conflito_versao', 'Cofre alterado.');
      const nome = b.nome != null ? String(b.nome).trim() : null;
      const cofres_visiveis = b.cofres_visiveis != null ? b.cofres_visiveis : null;
      const e = this.exigirDesafio(b, {
        acao: 'conexoes.cofres.editar',
        alvo: { cofre_id: cofre.id, nome, cofres_visiveis, trocar_credencial: b.credencial != null },
        tipo: cofre.escopo === 'pessoal' ? 'titular' : 'nivel3',
      }); if (e) return e;
      if (nome) cofre.nome = nome;
      if (cofres_visiveis) cofre.cofres_visiveis = cofres_visiveis;
      if (b.credencial != null) { cofre.estado = 'nao_testado'; cofre.ultimo_erro_sanitizado = undefined; }
      cofre.etag = `${cofre.etag}+`;
      cofre.atualizado_em = t;
      return ok({ cofre: { ...cofre } });
    }
    if (c === '/api/v1/conexoes/cofres' && metodo === 'POST') {
      const conhecidas = ['nome', 'provedor', 'escopo', 'prioridade', 'credencial', 'lista_acesso', 'cofres_visiveis', 'desafio_id'];
      if (Object.keys(b).some((k) => !conhecidas.includes(k))) return erro(400, 'requisicao.invalida', 'Campo desconhecido.');
      if (!['local_hkdf', 'proton_pass', 'onepassword', 'lastpass', 'bitwarden'].includes(b.provedor) || !['pessoal', 'restrito', 'time'].includes(b.escopo)) return erro(400, 'requisicao.invalida', 'provedor ou escopo.');
      const nome = String(b.nome || '').trim();
      if (!nome || nome.length > 64) return erro(400, 'campo.invalido', 'nome');
      const lista = Array.isArray(b.lista_acesso) ? b.lista_acesso : [];
      if (b.escopo !== 'restrito' && lista.length) return erro(400, 'campo.invalido', 'lista_acesso');
      if (b.provedor !== 'local_hkdf' && !String(b.credencial || '').trim()) return erro(400, 'cofre.credencial_obrigatoria', 'Cofre externo exige credencial.');
      if (b.provedor === 'local_hkdf' && b.credencial !== undefined) return erro(400, 'cofre.credencial_inesperada', 'Cofre local não recebe credencial.');
      const e = this.exigirDesafio(b, { acao: 'conexoes.cofres.criar', alvo: { nome, provedor: b.provedor, escopo: b.escopo, lista_acesso: lista }, tipo: b.escopo === 'pessoal' ? 'titular' : 'nivel3' }); if (e) return e;
      const cofre = cofreMeta({ id: `cf_${this.seq++}`, nome, provedor: b.provedor, escopo: b.escopo, dono_pessoa: b.escopo === 'pessoal' ? this.eu.pessoa : undefined, criado_em: t });
      this.cofres.push(cofre);
      return ok({ cofre }, 201);
    }
    // c5_cofres.rs criar_chave (`CorpoCriarChave`, deny_unknown_fields). O valor não entra no estado do
    // mundo: só o sufixo mascarado, como a projeção do servidor.
    if (c === '/api/v1/conexoes/chaves' && metodo === 'POST') return this.criarChave(b);
    if (c.startsWith('/api/v1/conexoes/')) return ok({});
    return null;
  }

  /**
   * c7_extensao.rs `alterar_sessao` (PATCH, `CorpoAlterarSessao` deny_unknown_fields: estado ativo|pausado,
   * modo todas|grupo|aprovar, allowlist_transfer, perguntar_dominio_novo) e `revogar_sessao` (POST, corpo
   * vazio; já revogada → 200 `repetido`). Inexistente → 404; revogada no PATCH → 409.
   */
  mudarSessaoExtensao(idTxt, acao, b) {
    const id = /^\d{1,19}$/.test(idTxt) ? Number(idTxt) : NaN;
    if (!Number.isFinite(id)) return erro(400, 'contrato.campo_invalido', 'id inválido.');
    const s = this.sessoesExtensao.find((x) => x.id === id);
    if (acao === 'revogar') {
      if (Object.keys(b).length) return erro(400, 'contrato.campo_invalido', 'Esta rota não aceita campos no corpo.');
      if (!s) return erro(404, 'recurso.nao_encontrado', 'Sessão da extensão não encontrada.');
      if (s.estado === 'revogado') return ok({ repetido: true, id, estado: 'revogado' });
      s.estado = 'revogado';
      s.atualizado_em = Date.now();
      return ok({ id, estado: 'revogado' });
    }
    if (acao !== 'PATCH') return null;
    const campos = ['estado', 'modo', 'allowlist_transfer', 'perguntar_dominio_novo'];
    if (Object.keys(b).some((k) => !campos.includes(k))) return erro(400, 'contrato.campo_desconhecido', 'Campo desconhecido no corpo.');
    if (!Object.keys(b).length) return erro(400, 'contrato.campo_invalido', 'Nada a alterar.');
    if (b.estado === 'revogado') return erro(400, 'contrato.campo_invalido', 'Para revogar, use POST …/sessoes/{id}/revogar.');
    if (b.estado !== undefined && !['ativo', 'pausado'].includes(b.estado)) return erro(400, 'contrato.campo_invalido', 'estado inválido (ativo ou pausado).');
    if (b.modo !== undefined && !['acesso_total', 'todas', 'grupo', 'aprovar'].includes(b.modo)) return erro(400, 'contrato.campo_invalido', 'modo inválido (acesso_total, todas, grupo ou aprovar).');
    if (!s) return erro(404, 'recurso.nao_encontrado', 'Sessão da extensão não encontrada.');
    if (s.estado === 'revogado') return erro(409, 'extensao.sessao_revogada', 'Sessão da extensão revogada.');
    for (const k of campos) if (b[k] !== undefined) s[k] = b[k];
    s.atualizado_em = Date.now();
    return ok({ sessao: { ...s } });
  }

  /** c7_extensao.rs `criar_pareamento`: 201 `{ok, codigo, convite, link_conexao, chave_servidor, expira_em (ms), sessao_id}`. */
  criarPareamentoExtensao(b) {
    if (b.nome_sugerido !== undefined && (typeof b.nome_sugerido !== 'string' || b.nome_sugerido.trim().length > 80)) return erro(400, 'contrato.campo_invalido', 'nome_sugerido inválido (até 80 caracteres).');
    if (b.sessao_id !== undefined) {
      const s = this.sessoesExtensao.find((x) => x.id === b.sessao_id);
      if (!s) return erro(404, 'recurso.nao_encontrado', 'Sessão da extensão não encontrada.');
      if (s.estado === 'revogado') return erro(409, 'extensao.sessao_revogada', 'Sessão da extensão revogada.');
    }
    const n = this.pareamentosExtensao.length + 1;
    const codigo = `CPC-${String(n).padStart(43, 'A')}`;
    const convite = `corppane-chrome:1.payload_${n}.sig_${n}`;
    const link_conexao = `https://portal.exemplo/#${convite}`;
    const chave_servidor = 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc';
    const expira_em = Date.now() + 600000;
    this.pareamentosExtensao.push({ codigo, convite, link_conexao, chave_servidor, expira_em, sessao_id: b.sessao_id ?? null });
    return ok({ codigo, convite, link_conexao, chave_servidor, expira_em, sessao_id: b.sessao_id ?? null }, 201);
  }

  /** c7_conexoes.rs `abrir_sessao` (:1171) com `CorpoSessao` (:1146, deny_unknown_fields). */
  abrirSessaoNav(perfilId, b) {
    const campos = ['area_id', 'modo_controle', 'superficie', 'largura', 'altura', 'dpr', 'ajuda_id', 'duracao_s'];
    if (Object.keys(b).some((k) => !campos.includes(k))) return erro(400, 'contrato.campo_desconhecido', 'Campo desconhecido no corpo.');
    if (b.modo_controle !== undefined && !['observar', 'assumido'].includes(b.modo_controle)) return erro(400, 'contrato.corpo_invalido', 'modo_controle deve ser "observar" ou "assumido".');
    if (b.superficie !== undefined && !['desktop', 'mobile', 'web'].includes(b.superficie)) return erro(400, 'contrato.corpo_invalido', 'superficie inválida.');
    const pf = this.perfisNav.find((x) => x.id === perfilId);
    if (!pf) return erro(404, 'recurso.nao_encontrado', 'Perfil não encontrado.');
    const viva = this.sessoesNav.find((x) => x.perfil_id === perfilId && x.estado === 'ativa');
    if (viva) return ok({ ok: true, anexada: true, sessao: { ...viva } });
    const t = agora();
    const s = { id: `sc_${this.seq++}`, perfil_id: perfilId, area_id: b.area_id || null, modo_controle: b.modo_controle || 'observar', superficie: b.superficie || 'web', estado: 'ativa', fps_alvo: 10, largura: b.largura || 1280, altura: b.altura || 800, dpr: b.dpr || 1, ajuda_id: b.ajuda_id || null, iniciada_em: t, ultima_entrada_em: null, expira_em: t + (b.duracao_s || 3600), encerrada_em: null };
    this.sessoesNav.push(s);
    return ok({ ok: true, sessao: { ...s } }, 201);
  }

  /** assumir (:1302), devolver (:1334, CorpoDevolver {encerrar}); fluxo/entrada/captura conferem e dão 501 (ponte). */
  acaoSessaoNav(perfilId, sessaoId, acao, b) {
    const s = this.sessoesNav.find((x) => x.id === sessaoId);
    if (!s || s.perfil_id !== perfilId) return erro(404, 'recurso.nao_encontrado', 'Sessão de navegador não encontrada neste perfil.');
    if (acao === 'devolver') {
      if (Object.keys(b).some((k) => k !== 'encerrar')) return erro(400, 'contrato.campo_desconhecido', 'Campo desconhecido no corpo.');
      if (s.estado === 'encerrada') return b.encerrar ? ok({ ok: true, repetido: true, sessao: { ...s } }) : erro(409, 'navegador.sessao_encerrada', 'Sessão de navegador já encerrada.');
      if (b.encerrar) { s.estado = 'encerrada'; s.encerrada_em = agora(); } else s.modo_controle = 'observar';
      return ok({ ok: true, sessao: { ...s } });
    }
    if (s.estado === 'encerrada') return erro(409, 'navegador.sessao_encerrada', 'Sessão de navegador já encerrada.');
    if (acao === 'assumir') { s.modo_controle = 'assumido'; return ok({ ok: true, sessao: { ...s } }); }
    if (acao === 'entrada') {
      if (s.modo_controle !== 'assumido') return erro(403, 'navegador.somente_observacao', 'Sessão só de observação.');
      if (Object.keys(b).some((k) => k !== 'eventos') || !Array.isArray(b.eventos) || !b.eventos.length || b.eventos.length > 32 || b.eventos.some((e) => !e || !['mouse', 'roda', 'tecla', 'toque'].includes(e.categoria))) return erro(400, 'contrato.corpo_invalido', 'Lote de entrada inválido.');
    }
    return erro(501, 'servidor.nao_ligado', 'A ponte do navegador não está ligada.');
  }

  criarChave(b) {
    const t = agora();
    const conhecidas = ['nome', 'escopo', 'dono_ou_app_id', 'cofre_id', 'valor', 'campos', 'tipo', 'uso', 'alvos', 'servico', 'finalidade', 'expira_em', 'desafio_id'];
    if (Object.keys(b).some((k) => !conhecidas.includes(k))) return erro(400, 'requisicao.invalida', 'Campo desconhecido.');
    const camposMapa = b.campos && typeof b.campos === 'object' ? b.campos : {};
    const valEf = typeof b.valor === 'string' && b.valor ? b.valor : String(camposMapa.senha || Object.values(camposMapa)[0] || '');
    if (typeof b.nome !== 'string' || !['pessoal', 'restrito', 'time', 'app'].includes(b.escopo) || typeof b.cofre_id !== 'string') return erro(400, 'requisicao.invalida', 'Corpo inválido.');
    if (!/^[A-Z0-9_]{2,64}$/.test(b.nome)) return erro(400, 'chave.nome_invalido', 'Nome inválido.');
    if (!valEf || valEf.length > 8192 || /[\r\n]/.test(valEf)) return erro(400, 'chave.valor_invalido', 'Valor inválido.');
    if (b.escopo === 'app' && !b.dono_ou_app_id) return erro(400, 'campo.invalido', 'dono_ou_app_id');
    if (b.escopo !== 'pessoal' && !this.ehAdmin()) return erro(403, 'acesso.requer_nivel3_admin', 'Cofres e chaves do time, restritos ou de app só são geridos por administrador com Nível 3.');
    const cofre = this.cofres.find((x) => x.id === b.cofre_id.trim() && (x.escopo !== 'pessoal' || x.dono_pessoa === this.eu.pessoa));
    if (!cofre) return erro(404, 'cofre.nao_encontrado', 'Cofre não encontrado.');
    const temModelo = b.tipo !== undefined || b.uso !== undefined || b.alvos !== undefined;
    const alvosNorm = Array.isArray(b.alvos) ? [...new Set(b.alvos.map((a) => String(a).trim()).filter(Boolean))].sort() : [];
    const baseAlvo = { nome: b.nome, escopo: b.escopo, cofre_id: cofre.id, dono_ou_app_id: b.dono_ou_app_id ? String(b.dono_ou_app_id).trim() : null };
    const alvo = temModelo ? { ...baseAlvo, tipo: b.tipo || 'api', uso: b.uso || 'intermediado', alvos: alvosNorm } : baseAlvo;
    const e = this.exigirDesafio(b, { acao: 'conexoes.chaves.criar', alvo, tipo: b.escopo === 'pessoal' ? 'titular' : 'nivel3' }); if (e) return e;
    if (cofre.escopo !== (b.escopo === 'app' ? 'time' : b.escopo)) return erro(422, 'chave.cofre_incompativel', 'O cofre de destino não aceita chave deste escopo.');
    if (this.chaves.some((x) => x.nome === b.nome && x.cofre_id === cofre.id)) return erro(409, 'chave.ja_existe', 'Já existe chave com este nome neste cofre.');
    const camposMeta = Object.entries(camposMapa).filter(([, v]) => String(v).trim()).map(([k, v]) => ({
      chave: k,
      tipo_valor: String(v).startsWith('pass://') ? 'referencia_externa' : 'secreto_local',
      sufixo_mascarado: `••••${String(v).slice(-4)}`,
    }));
    const ch = chaveMeta({
      id: `ch_${this.seq++}`,
      nome: b.nome,
      escopo: b.escopo,
      dono_ou_app_id: b.escopo === 'pessoal' ? this.eu.pessoa : (baseAlvo.dono_ou_app_id || '_'),
      cofre_id: cofre.id,
      tipo_valor: cofre.provedor === 'proton_pass' && valEf.startsWith('pass://') ? 'referencia_externa' : 'secreto_local',
      sufixo_mascarado: `••••${valEf.slice(-4)}`,
      tipo: temModelo ? (b.tipo || 'api') : 'api',
      uso: temModelo ? (b.uso || 'intermediado') : 'intermediado',
      alvos: temModelo ? alvosNorm : [],
      campos: camposMeta,
      criado_em: t,
      rotacionado_em: t,
      etag: `e${this.seq}`,
    });
    this.chaves.push(ch);
    return ok({ chave: { ...ch } }, 201);
  }

  /**
   * c5_cofres.rs mover_chave + planejar_mover_na_conexao: destino visível (pessoal só o próprio), outro
   * cofre, os dois locais, escopo aceito, CAS, ampliação só confirmada; depois a prova (titular se chave
   * e destino são pessoais, senão Nível 3 de administrador), ação `conexoes.chaves.mover`.
   */
  moverChave(id, b) {
    const ch = this.chaves.find((x) => x.id === id);
    if (!ch) return erro(404, 'chave.nao_encontrada', 'Chave não encontrada.');
    const destino = this.cofres.find((x) => x.id === String(b.cofre_id).trim() && (x.escopo !== 'pessoal' || x.dono_pessoa === this.eu.pessoa));
    if (!destino) return erro(404, 'cofre.nao_encontrado', 'Cofre não encontrado.');
    const osDoisPessoais = ch.escopo === 'pessoal' && destino.escopo === 'pessoal';
    if (!osDoisPessoais && !this.ehAdmin()) return erro(403, 'acesso.requer_nivel3_admin', 'Cofres e chaves do time, restritos ou de app só são geridos por administrador com Nível 3.');
    if (ch.tipo_valor !== 'secreto_local' || destino.provedor !== 'local_hkdf') return erro(501, 'servidor.nao_ligado', 'Cofre externo.');
    if (destino.id === ch.cofre_id) return erro(422, 'chave.mover_mesmo_cofre', 'A chave já está neste cofre.');
    const escopoDestino = ch.escopo === 'app' ? (destino.escopo === 'time' ? 'app' : null) : destino.escopo;
    if (!escopoDestino) return erro(422, 'chave.cofre_incompativel', 'O cofre de destino não aceita chave deste escopo.');
    if (ch.etag !== b.etag_base) return erro(409, 'chave.conflito_versao', 'A chave mudou desde que foi lida.');
    const amplia = escopoDestino !== 'pessoal' && ch.escopo !== 'time' && !(ch.escopo === 'app' && escopoDestino === 'app');
    if (amplia && !b.ampliar_acesso) return erro(409, 'chave.mover_amplia_acesso', 'No cofre de destino a chave fica legível por quem não a lia; confirme com ampliar_acesso.');
    const alvo = { chave_id: ch.id, cofre_origem_id: ch.cofre_id, cofre_destino_id: destino.id, ampliar_acesso: !!b.ampliar_acesso };
    const e = this.exigirDesafio(b, { acao: 'conexoes.chaves.mover', alvo, tipo: osDoisPessoais ? 'titular' : 'nivel3' }); if (e) return e;
    ch.cofre_id = destino.id;
    ch.escopo = escopoDestino;
    ch.dono_ou_app_id = escopoDestino === 'pessoal' ? this.eu.pessoa : escopoDestino === 'restrito' ? destino.id : escopoDestino === 'app' ? ch.dono_ou_app_id : '_';
    ch.etag = `${ch.etag}>`;
    this.chavesMovidas = (this.chavesMovidas || 0) + 1;
    return ok({ ok: true, chave: { ...ch } });
  }

  /** montar_alvo_nivel3_pareamento_central (clientes-nativos/pareamento.rs). */
  alvoPareamento(id, p, escopo) {
    return { pareamento_id: id, pessoa: this.eu.pessoa, escopo, chave_publica: Buffer.from('chave-publica-do-aparelho-32b').toString('base64url'), algoritmo: 'ed25519', nome: p.nome, plataforma: p.plataforma };
  }

  /** alvos_nivel3 (m1_aparelhos.rs): só os escopos que exigem Nível 3 (admin, ou todos se nasceu admin). */
  nivel3Pareamento(id, p) {
    const escopos = p.admin ? ['leitura', 'operacao', 'admin'] : ['admin'];
    return { acao_codigo: 'aparelhos.parear', alvos: Object.fromEntries(escopos.map((e) => [e, this.alvoPareamento(id, p, e)])) };
  }

  abrirAlteracao(tipo, exigeProva) {
    const t = agora();
    this.alteracao = { id: `alt_${this.seq++}`, tipo, confirma_ate: iso(t + 90), exige_prova: exigeProva, prova_vista: false, token: `tok-${this.seq++}` };
    return ok({ alteracao: { id: this.alteracao.id, tipo, confirma_ate: this.alteracao.confirma_ate, exige_prova: exigeProva, token_confirmacao: this.alteracao.token } }, 202);
  }
}

/** QR de mentira (padrão determinístico de 0/1) só para o teste do desenho em <canvas>. */
export function qrFalso(n) {
  return Array.from({ length: n }, (_, y) => Array.from({ length: n }, (_, x) => ((x * 7 + y * 13 + x * y) % 3 === 0 ? '1' : '0')).join(''));
}

/** Rotas que este mundo atende (o resto vai para o servidor simulado). */
export function ehRotaN4(caminho, metodo = 'GET') {
  if (metodo === 'DELETE' && /^\/api\/v1\/apps\/[^/]+$/.test(caminho)) return true;
  return /^\/api\/v1\/(rede|config\/(rede|agentes|conta|pessoas|convites|avisos|roteador|ditado|empresa|instalacao|atualizacoes)|agentes\/limites|aparelhos|auth\/(nivel3|titular)\/desafios|ajuda|publicados|habilidades|biblioteca|conexoes)(\/|$)/.test(caminho)
    || /^\/api\/v1\/apps\/[^/]+\/(chaves|registros|acessos|publicar|parar|apagar\/preparar|icone)$/.test(caminho)
    || /^\/api\/v1\/apps\/[^/]+\/chaves\/[^/]+$/.test(caminho)
    || (metodo === 'PUT' && /^\/api\/v1\/areas\/[^/]+\/membros$/.test(caminho));
}
