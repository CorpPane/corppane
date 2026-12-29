// Credencial inline dentro do cartão da Dúvida (Por ti e dentro da conversa).
// Mostra automaticamente o formulário mascarado para guardar chaves/tokens direto no cofre:
//   1. quando existe pedido pendente em `GET /api/v1/conexoes/chaves/pedidos` ligado à conversa/dúvida;
//   2. quando o texto da dúvida pede explicitamente uma chave, token ou credencial.
// Zero bytes na Faixa 1, zero HTML cru, zero estilo inline (CSP C-8 / Trusted Types),
// nenhum valor secreto vai para console, storage, data-* ou histórico do chat.

import { h, botao, limpar } from '../dom.js';
import { chamar, novaChave, mensagemAmigavel, enc } from '../api.js';
import { avisar } from '../dialogos.js';
import { estado, ouvir, podeEscrever } from '../estado.js';
import { txt } from '../util.js';

const RE_NOME_CHAVE = /^[A-Z0-9_]{2,64}$/;
const RE_NOME_CANDIDATO = /\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b/g;
const RE_PALAVRA_CHAVE_NOME = /(?:^|_)(?:KEY|TOKEN|SECRET|SENHA|PASS|API|CRED|LEITURA|WEBHOOK|PAT|AUTH)(?:_|$)/;
const RE_BLOCOS_CITADOS = /<<<[\s\S]*?>>>|«[^»]{0,4000}»/g;
const RE_PEDIDO_CREDENCIAL_FORTE = /\b(?:sk_test_|sk_live_|pedido\s+de\s+chave|tela\s+de\s+chaves|conex[õo]es\s*[›>]\s*chaves|col[ae]\s+no\s+pedido|cadastr(?:e|ar)\s+(?:a\s+chave|o\s+token|a\s+credencial)|guard(?:e|ar)\s+(?:a\s+chave|o\s+token|a\s+credencial|no\s+cofre)|inform(?:e|ar)\s+(?:a\s+chave|o\s+token|a\s+credencial)|envi(?:e|ar)\s+(?:a\s+chave|o\s+token|a\s+credencial)|forne(?:ç|c)(?:a|er)\s+(?:a\s+chave|o\s+token|a\s+credencial)|copi[ae]\s+(?:a\s+chave\s+secreta|o\s+token)|\.secrets\/[a-z0-9._-]+\.env)\b/i;
const RE_CREDENCIAL_COM_ACAO = /\b(?:chave\s+de\s+(?:teste|api)|chave\s+secreta|token\s+(?:de\s+api|somente[\s-]leitura|novo))\b/i;
const RE_ACAO_GUARDAR_COFRE = /\b(?:col[ae]r?\b|cadastr|guard|cofre|pedido|conex[õo]es|tela\s+de\s+chaves|adicionar\s+chave|salvar\s+(?:a\s+)?chave)\b/i;
const RE_URL_BRUTA = /\bhttps:\/\/[^\s),;'"<>`\]}]+/gi;
const RE_DESTINO_URL = /(?:destino(?:\s+a\s+liberar)?|alvos?(?:\s+permitidos?)?)\s*:?\s*(https:\/\/[^\s),;'"<>`\]}]+)/gi;
const RE_HOST_PAINEL = /^(?:dashboard|console|app|portal|account|accounts|myaccount|settings)\./i;
const RE_MODO_SENHA = /\b(?:tipo\s*:\s*senha|tipo\s+senha|senha\s+de\s+site|preencher_cofre|login\.[a-z0-9.-]+)\b/i;
const RE_MODO_PROCESSO = /\b(?:modo(?:\s+de\s+uso)?\s*:?\s*[«"']?processo|processo\s*\/\s*cli|orq-chave)\b/i;
const MAX_OPCOES_PROTON = 100;

const MODOS_CHAVE_INLINE = Object.freeze({
  intermediado: { tipo: 'api', uso: 'intermediado', rotulo: 'Intermediado — só no servidor (padrão seguro)' },
  processo: { tipo: 'env', uso: 'processo', rotulo: 'Processo / CLI (orq-chave e login do GitHub)' },
  senha: { tipo: 'senha', uso: 'intermediado', rotulo: 'Senha de site (só navegador)' },
});

/** Campos padrão quando o pedido/modo é login de site (`tipo = senha`) sem lista própria. */
export const CAMPOS_LOGIN_PADRAO = Object.freeze([
  {
    chave: 'usuario',
    rotulo: 'E-mail, CPF ou usuário',
    tipo: 'texto',
    obrigatorio: false,
    secreto: false,
    dica: 'Fica cifrado só no Cofre (nunca vai pro chat)',
  },
  {
    chave: 'senha',
    rotulo: 'Senha',
    tipo: 'senha',
    obrigatorio: true,
    secreto: true,
    dica: '',
  },
  {
    chave: 'totp',
    rotulo: '2FA / TOTP (opcional)',
    tipo: 'totp',
    obrigatorio: false,
    secreto: true,
    dica: 'Referência pass://…/totp ou segredo 2FA',
  },
]);

/** Resolve a lista de campos declarados a exibir no formulário (ou vazio para campo único). */
export function resolverCamposFormulario(pedido = null, modoUso = 'intermediado') {
  if (pedido && Array.isArray(pedido.campos) && pedido.campos.length > 0) {
    return pedido.campos
      .filter((c) => c && txt(c.chave).trim())
      .map((c) => ({
        chave: txt(c.chave).trim().toLowerCase(),
        rotulo: txt(c.rotulo).trim() || txt(c.chave).trim(),
        tipo: txt(c.tipo, 'senha').trim().toLowerCase(),
        obrigatorio: c.obrigatorio !== false,
        secreto: c.secreto !== false,
        dica: txt(c.dica).trim(),
      }));
  }
  if (modoUso === 'senha') return CAMPOS_LOGIN_PADRAO;
  return [];
}

/** Mapeia os campos de um item Proton Pass para os campos declarados do formulário (1 clique). */
export function mapearCamposProton(item, camposLista = [], campoSel = 'password') {
  if (!item) return {};
  const cofreRef = txt(item.cofre) || txt(item.share_id);
  const itemRef = txt(item.titulo) || txt(item.item_id);
  const disponiveis = Array.isArray(item.campos) && item.campos.length ? item.campos.map((x) => txt(x)) : ['password'];
  const buscarCampo = (candidatos) => {
    for (const c of candidatos) {
      const achado = disponiveis.find((d) => d.toLowerCase() === c.toLowerCase());
      if (achado) return achado;
    }
    return '';
  };
  const mapa = {};
  for (const def of camposLista) {
    const k = def.chave;
    let alvoProton = '';
    if (k === 'usuario' || k === 'email' || k === 'login' || k === 'username') {
      alvoProton = buscarCampo(['username', 'email', k]);
    } else if (k === 'senha' || k === 'password') {
      alvoProton = buscarCampo(['password', k]);
    } else if (k === 'totp' || k === 'otp' || k === '2fa') {
      alvoProton = buscarCampo(['totp', 'otp', k]);
    } else {
      alvoProton = buscarCampo([k]);
    }
    if (alvoProton) {
      mapa[k] = `pass://${cofreRef}/${itemRef}/${alvoProton}`;
    }
  }
  if (!Object.keys(mapa).length && camposLista.length) {
    const dest = camposLista.find((d) => d.chave === 'senha' || d.secreto) || camposLista[0];
    mapa[dest.chave] = `pass://${cofreRef}/${itemRef}/${campoSel || disponiveis[0]}`;
  }
  return mapa;
}

function limparMapaCampos(campos) {
  const out = {};
  if (!campos || typeof campos !== 'object') return out;
  for (const [k, v] of Object.entries(campos)) {
    const chave = txt(k).trim().toLowerCase();
    const val = String(v ?? '');
    if (chave && val.trim()) out[chave] = val;
  }
  return out;
}

function valorPrincipalDe(valor, camposLimpos) {
  const direto = String(valor || '');
  if (direto.trim()) return direto;
  for (const pref of ['senha', 'password', 'secret', 'token', 'api_key', 'chave']) {
    if (camposLimpos[pref] && camposLimpos[pref].trim()) return camposLimpos[pref];
  }
  const primeiro = Object.values(camposLimpos).find((v) => String(v).trim());
  return primeiro || '';
}

/** Detecta o modo de uso mais provável a partir da declaração do pedido, texto ou nome da chave. */
export function detectarModoUsoSugerido(texto = '', nome = '', pedido = null) {
  if (pedido && txt(pedido.uso) === 'processo') return 'processo';
  if (pedido && txt(pedido.tipo) === 'senha') return 'senha';
  const n = txt(nome).trim().toUpperCase();
  const s = txt(texto);
  if (/(?:^|_)SENHA(?:_|$)/.test(n) || RE_MODO_SENHA.test(s)) return 'senha';
  if (RE_MODO_PROCESSO.test(s)) return 'processo';
  return 'intermediado';
}

/** Filtra metadados de itens Proton Pass por todas as palavras da consulta (case-insensitive). */
export function filtrarItensProton(itens = [], consulta = '') {
  const todos = Array.isArray(itens) ? itens : [];
  const partes = txt(consulta).trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!partes.length) return todos;
  return todos.filter((it) => {
    const alvo = [
      txt(it && it.cofre),
      txt(it && it.titulo),
      ...(Array.isArray(it && it.urls) ? it.urls.map((u) => txt(u)) : []),
    ].join(' ').toLowerCase();
    return partes.every((p) => alvo.includes(p));
  });
}

function sugerirTermosFiltroProton(nome = '', servico = '', alvos = []) {
  const candidatos = [];
  const add = (v) => {
    const limpo = txt(v).trim().toLowerCase();
    if (limpo.length >= 3 && !candidatos.includes(limpo)) candidatos.push(limpo);
  };
  for (const a of Array.isArray(alvos) ? alvos : []) {
    const u = normalizarUrlHttps(a);
    if (u && u.hostname) {
      add(u.hostname);
      const partesHost = u.hostname.split('.').filter((x) => !['www', 'login', 'accounts', 'account', 'app', 'api', 'com', 'net', 'org', 'br', 'io', 'dev'].includes(x));
      if (partesHost[0]) add(partesHost[0]);
    }
  }
  const stop = new Set(['senha', 'key', 'token', 'secret', 'api', 'pass', 'auth', 'cred', 'chave', 'consultoria', 'teste', 'test', 'prod', 'producao', 'leitura']);
  for (const raw of `${txt(servico)} ${txt(nome)}`.toLowerCase().split(/[^a-z0-9.]+/)) {
    if (raw.length >= 3 && !stop.has(raw)) add(raw);
  }
  return candidatos;
}

const CACHE_TTL_MS = 20_000;
const CACHE_PROTON_TTL_MS = 300_000;
const estadoLocalChave = new Map();
const cacheItensProton = new Map();
let cachePedidos = { em: 0, lista: [], promessa: null };
let cacheCofres = { em: 0, lista: [], preferidoId: '', promessa: null };
let escutasLigadas = false;

function garantirEscutas() {
  if (escutasLigadas) return;
  escutasLigadas = true;
  const limparCaches = () => {
    estadoLocalChave.clear();
    cacheItensProton.clear();
    cachePedidos = { em: 0, lista: [], promessa: null };
    cacheCofres = { em: 0, lista: [], preferidoId: '', promessa: null };
  };
  ouvir('estado-limpo', limparCaches);
  ouvir('area-trocada', limparCaches);
}

const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';

/** Limpa caches em memória (usado após guardar/dispensar e em testes). */
export function limparCacheDuvidaChaves() {
  estadoLocalChave.clear();
  cacheItensProton.clear();
  cachePedidos = { em: 0, lista: [], promessa: null };
  cacheCofres = { em: 0, lista: [], preferidoId: '', promessa: null };
}

function normalizarUrlHttps(bruto) {
  const s = txt(bruto).trim().replace(/[.,;:!?]+$/, '');
  if (!s) return null;
  try {
    const u = new URL(s);
    if (u.protocol !== 'https:' || !u.hostname) return null;
    return u;
  } catch {
    return null;
  }
}

function origemHttps(bruto) {
  const u = normalizarUrlHttps(bruto);
  return u ? u.origin : '';
}

function textoCompletoDuvida(d) {
  return [txt(d && d.titulo), txt(d && d.pergunta), txt(d && d.texto), txt(d && d.contexto)]
    .filter(Boolean)
    .join('\n');
}

/**
 * Extrai origens HTTPS de destino (alvos permitidos) citadas no pedido ou no texto da dúvida,
 * ignorando URLs de painel/documentação (`excluirUrls`, `dashboard.*`, etc.).
 */
export function extrairAlvosSugeridos(texto, excluirUrls = []) {
  const s = txt(texto);
  if (!s) return [];
  const excluidas = new Set(
    (Array.isArray(excluirUrls) ? excluirUrls : [excluirUrls])
      .map((u) => origemHttps(u))
      .filter(Boolean),
  );
  const achados = [];
  const incluir = (urlBruta) => {
    const orig = origemHttps(urlBruta);
    if (!orig || excluidas.has(orig) || achados.includes(orig)) return;
    achados.push(orig);
  };
  for (const m of s.matchAll(RE_DESTINO_URL)) incluir(m[1]);
  if (!achados.length) {
    for (const m of s.matchAll(RE_URL_BRUTA)) {
      const u = normalizarUrlHttps(m[0]);
      if (!u || excluidas.has(u.origin)) continue;
      if (RE_HOST_PAINEL.test(u.hostname)) continue;
      if (/^api\./i.test(u.hostname) || /\/api\b/i.test(u.pathname)) incluir(u.origin);
    }
  }
  return achados;
}

function extrairLinkOnde(texto) {
  const s = txt(texto);
  if (!s) return '';
  for (const m of s.matchAll(RE_URL_BRUTA)) {
    const u = normalizarUrlHttps(m[0]);
    if (!u) continue;
    if (RE_HOST_PAINEL.test(u.hostname) || /apikey|token|connected_apps|settings|billing/i.test(u.pathname)) {
      return u.href;
    }
  }
  return '';
}

/**
 * Seleciona pedidos `chaves_pedidos` pendentes ligados à dúvida (pela conversa/sessão ou pelo nome da chave).
 */
export function combinarPedidosComDuvida(d, pedidos = [], sessaoId = '') {
  if (!d || !Array.isArray(pedidos) || !pedidos.length) return [];
  const cid = d.conversa_id || d.conversaId || 0;
  const sidAlvo = txt(sessaoId || d.sessao || (cid ? `conversa:${cid}` : '')).trim();
  const convSessao = cid ? `conversa:${cid}` : '';
  const texto = textoCompletoDuvida(d);
  const textoSemSub = texto.replace(/_/g, '');

  const vistos = new Set();
  const res = [];
  for (const p of pedidos) {
    if (!p || !p.id || (p.estado && p.estado !== 'pendente')) continue;
    if (vistos.has(p.id)) continue;
    const pSid = txt(p.sessao_id).trim();
    const nome = txt(p.nome).trim();
    const nomeSemSub = nome.replace(/_/g, '');
    const bateSessao = Boolean(pSid && ((sidAlvo && pSid === sidAlvo) || (convSessao && pSid === convSessao)));
    const bateNome = Boolean(nome && (texto.includes(nome) || (nomeSemSub.length >= 8 && textoSemSub.includes(nomeSemSub))));
    if (bateSessao || bateNome) {
      vistos.add(p.id);
      res.push(p);
    }
  }
  return res;
}

function textoPrincipalSemCitacoes(d) {
  const principal = [txt(d && d.titulo), txt(d && d.pergunta), txt(d && d.texto)]
    .filter(Boolean)
    .join('\n');
  return principal.replace(RE_BLOCOS_CITADOS, ' ');
}

/**
 * Detecta quando o texto principal da dúvida pede para a pessoa cadastrar/colar uma chave ou
 * credencial no cofre, mesmo sem haver `chaves_pedidos` pendente. Ignora blocos citados
 * (`<<<...>>>` / `«...»`, como rascunhos de suporte) e texto interno de `contexto`.
 */
export function detectarCredencialNoTexto(d) {
  const textoPrincipal = textoPrincipalSemCitacoes(d);
  if (!textoPrincipal.trim()) return null;
  let nomeSugerido = '';
  for (const m of textoPrincipal.matchAll(RE_NOME_CANDIDATO)) {
    const cand = m[1];
    if (RE_NOME_CHAVE.test(cand) && RE_PALAVRA_CHAVE_NOME.test(cand)) {
      nomeSugerido = cand;
      break;
    }
  }
  const pedidoForte = RE_PEDIDO_CREDENCIAL_FORTE.test(textoPrincipal);
  const mencaoComAcao = RE_CREDENCIAL_COM_ACAO.test(textoPrincipal) && RE_ACAO_GUARDAR_COFRE.test(textoPrincipal);
  const nomeComAcao = Boolean(nomeSugerido) && RE_ACAO_GUARDAR_COFRE.test(textoPrincipal);
  if (!pedidoForte && !mencaoComAcao && !nomeComAcao) return null;
  const linkOnde = extrairLinkOnde(textoPrincipal);
  const alvos = extrairAlvosSugeridos(textoPrincipal, linkOnde ? [linkOnde] : []);
  return {
    nomeSugerido,
    alvos,
    onde: linkOnde,
  };
}

async function obterPedidosPendentes(chamarImpl = chamar, forcar = false) {
  const agora = Date.now();
  if (!forcar && cachePedidos.em && agora - cachePedidos.em < CACHE_TTL_MS) return cachePedidos.lista;
  if (!forcar && cachePedidos.promessa) return cachePedidos.promessa;
  cachePedidos.promessa = (async () => {
    try {
      const { dados } = await chamarImpl('/api/v1/conexoes/chaves/pedidos');
      const lista = Array.isArray(dados && dados.pedidos) ? dados.pedidos.filter((p) => p && (!p.estado || p.estado === 'pendente')) : [];
      cachePedidos = { em: Date.now(), lista, promessa: null };
      return lista;
    } catch {
      cachePedidos = { em: Date.now(), lista: [], promessa: null };
      return [];
    }
  })();
  return cachePedidos.promessa;
}

async function obterCofresElegiveis(chamarImpl = chamar, forcar = false) {
  const agora = Date.now();
  if (!forcar && cacheCofres.em && agora - cacheCofres.em < CACHE_TTL_MS) return cacheCofres;
  if (!forcar && cacheCofres.promessa) return cacheCofres.promessa;
  cacheCofres.promessa = (async () => {
    try {
      const { dados } = await chamarImpl('/api/v1/conexoes/cofres');
      const brutos = Array.isArray(dados && dados.cofres) ? dados.cofres : [];
      const lista = brutos.filter((c) => c && c.id && (c.provedor === 'local_hkdf' || c.provedor === 'proton_pass'));
      const preferidoId = txt(dados && dados.cofre_preferido_id).trim();
      cacheCofres = { em: Date.now(), lista, preferidoId, promessa: null };
      return cacheCofres;
    } catch {
      cacheCofres = { em: Date.now(), lista: [], preferidoId: '', promessa: null };
      return cacheCofres;
    }
  })();
  return cacheCofres.promessa;
}

function escolherCofrePadrao(cofres, preferidoId, sugeridoId = '') {
  if (!cofres.length) return null;
  const porId = (id) => (id ? cofres.find((c) => txt(c.id) === txt(id)) : null);
  return porId(sugeridoId)
    || porId(preferidoId)
    || cofres.find((c) => c.escopo === 'pessoal' && c.provedor === 'local_hkdf')
    || cofres.find((c) => c.provedor === 'local_hkdf')
    || cofres[0];
}

function parsearAlvosEntrada(bruto) {
  const lista = txt(bruto).split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
  const saida = [];
  for (const item of lista) {
    const norm = origemHttps(item) || item;
    if (!saida.includes(norm)) saida.push(norm);
  }
  return saida;
}

/**
 * Executa o fluxo completo de guardar um `chaves_pedidos` (+ campos declarados, modo de uso e
 * alvos permitidos) em 1 única confirmação de Passkey/Nível 3.
 */
export async function guardarPedidoChaveNaDuvida(pedido, {
  valor = '',
  campos = null,
  cofre,
  modoUso = 'intermediado',
  alvos = [],
  chamarImpl = chamar,
  obterDesafioImpl = null,
} = {}) {
  const camposLimpos = limparMapaCampos(campos);
  const v = valorPrincipalDe(valor, camposLimpos);
  if (!v.trim()) return { ok: false, erro: 'Informe o valor da credencial ou uma referência pass://…' };
  if (!cofre || !cofre.id) return { ok: false, erro: 'Escolha um cofre de destino.' };
  const alvosLimpos = [...parsearAlvosEntrada(Array.isArray(alvos) ? alvos.join(', ') : alvos)].sort();
  const spec = MODOS_CHAVE_INLINE[modoUso] || MODOS_CHAVE_INLINE.intermediado;
  const temModelo = modoUso !== 'intermediado' || alvosLimpos.length > 0;
  const alvo = temModelo
    ? { pedido_id: txt(pedido.id), cofre_id: txt(cofre.id), tipo: spec.tipo, uso: spec.uso, alvos: alvosLimpos }
    : { pedido_id: txt(pedido.id), cofre_id: txt(cofre.id) };
  const obterDesafio = obterDesafioImpl || (await import('./n4t-desafio.js')).obterDesafio;
  const tipoDesafio = (pedido.app_slug || (cofre && cofre.escopo !== 'pessoal'))
    ? 'admin_nivel3'
    : 'titular_reauth';
  const desafio = await obterDesafio(tipoDesafio, {
    acao_codigo: 'conexoes.chaves.pedidos.guardar',
    alvo,
  });
  if (!desafio) return { ok: false, cancelado: true };
  const corpo = {
    valor: v,
    ...(Object.keys(camposLimpos).length ? { campos: camposLimpos } : {}),
    cofre_id: txt(cofre.id),
    ...(temModelo ? { tipo: spec.tipo, uso: spec.uso, alvos: alvosLimpos } : {}),
    desafio_id: desafio,
  };
  const resp = await chamarImpl(`/api/v1/conexoes/chaves/pedidos/${enc(pedido.id)}/guardar`, {
    metodo: 'POST',
    corpo,
    chave: novaChave(),
  });
  const chaveMeta = resp && resp.dados && resp.dados.chave ? resp.dados.chave : null;
  cachePedidos.em = 0;
  return {
    ok: true,
    chave: chaveMeta,
    modoUso,
    alvos: alvosLimpos,
    camposNomes: Object.keys(camposLimpos),
    avisoAlvos: '',
  };
}

/**
 * Cria diretamente uma chave no cofre (quando não há `chaves_pedidos` pendente) + campos, modo de
 * uso e alvos em 1 única confirmação de Passkey/Nível 3.
 */
export async function criarChaveNaDuvida({
  nome,
  valor = '',
  campos = null,
  cofre,
  modoUso = 'intermediado',
  alvos = [],
  servico = '',
  finalidade = '',
  chamarImpl = chamar,
  obterDesafioImpl = null,
} = {}) {
  const nomeOk = txt(nome).trim().toUpperCase().replace(/[^A-Z0-9_]+/g, '_');
  if (!RE_NOME_CHAVE.test(nomeOk)) {
    return { ok: false, erro: 'Nome inválido: use só A-Z, 0-9 e _ (2 a 64 caracteres).' };
  }
  const camposLimpos = limparMapaCampos(campos);
  const v = valorPrincipalDe(valor, camposLimpos);
  if (!v.trim()) return { ok: false, erro: 'Informe o valor da credencial ou uma referência pass://…' };
  if (!cofre || !cofre.id) return { ok: false, erro: 'Escolha um cofre de destino.' };
  const escopo = txt(cofre.escopo, 'pessoal');
  const dono_ou_app_id = escopo === 'pessoal'
    ? (txt(estado.eu && estado.eu.pessoa) || null)
    : (escopo === 'restrito' ? txt(cofre.id) : null);
  const alvosLimpos = [...parsearAlvosEntrada(Array.isArray(alvos) ? alvos.join(', ') : alvos)].sort();
  const spec = MODOS_CHAVE_INLINE[modoUso] || MODOS_CHAVE_INLINE.intermediado;
  const temModelo = modoUso !== 'intermediado' || alvosLimpos.length > 0;
  const alvo = temModelo
    ? { nome: nomeOk, escopo, cofre_id: txt(cofre.id), dono_ou_app_id, tipo: spec.tipo, uso: spec.uso, alvos: alvosLimpos }
    : { nome: nomeOk, escopo, cofre_id: txt(cofre.id), dono_ou_app_id };
  const obterDesafio = obterDesafioImpl || (await import('./n4t-desafio.js')).obterDesafio;
  const tipoDesafio = escopo === 'pessoal' ? 'titular_reauth' : 'admin_nivel3';
  const desafio = await obterDesafio(tipoDesafio, {
    acao_codigo: 'conexoes.chaves.criar',
    alvo,
  });
  if (!desafio) return { ok: false, cancelado: true };
  const corpo = {
    nome: nomeOk,
    escopo,
    cofre_id: txt(cofre.id),
    ...(dono_ou_app_id ? { dono_ou_app_id } : {}),
    valor: v,
    ...(Object.keys(camposLimpos).length ? { campos: camposLimpos } : {}),
    ...(temModelo ? { tipo: spec.tipo, uso: spec.uso, alvos: alvosLimpos } : {}),
    ...(servico ? { servico: servico.slice(0, 80) } : {}),
    ...(finalidade ? { finalidade: finalidade.slice(0, 240) } : {}),
    desafio_id: desafio,
  };
  const resp = await chamarImpl('/api/v1/conexoes/chaves', {
    metodo: 'POST',
    corpo,
    chave: novaChave(),
  });
  const chaveMeta = resp && resp.dados && resp.dados.chave ? resp.dados.chave : null;
  return {
    ok: true,
    nome: nomeOk,
    chave: chaveMeta,
    modoUso,
    alvos: alvosLimpos,
    camposNomes: Object.keys(camposLimpos),
    avisoAlvos: '',
  };
}

function construirCartaoInline({
  chaveEstado,
  modo,
  pedido = null,
  sugestao = null,
  textoDuvida = '',
  cofresInfo,
  ctx,
  redesenhar,
}) {
  const local = estadoLocalChave.get(chaveEstado) || null;
  const nomeInicial = pedido ? txt(pedido.nome) : txt(sugestao && sugestao.nomeSugerido);
  const ondeUrl = pedido ? txt(pedido.onde) : txt(sugestao && sugestao.onde);
  const linkSeguro = normalizarUrlHttps(ondeUrl);

  if (local && local.estado === 'guardada') {
    const detalhes = [
      local.sufixo ? local.sufixo : null,
      local.campos && local.campos.length ? `Campos: ${local.campos.join(', ')}` : null,
      local.alvos && local.alvos.length ? `Alvos: ${local.alvos.join(', ')}` : null,
    ].filter(Boolean);
    return h('div.n3a-duv-perm.n3a-duv-chave-item', {
      'data-duvida-chave': chaveEstado,
      'data-duvida-chave-estado': 'guardada',
    },
      h('div.n3a-duv-perm-cab',
        h('strong.mono', local.nome || nomeInicial),
        h('span.selo.ok', 'Guardada no cofre')),
      detalhes.length ? h('p.apoio.n3a-duv-perm-desc', detalhes.join(' · ')) : null,
      local.aviso ? h('p.alerta', local.aviso) : null);
  }

  if (local && local.estado === 'dispensada') {
    return h('div.n3a-duv-perm.n3a-duv-chave-item', {
      'data-duvida-chave': chaveEstado,
      'data-duvida-chave-estado': 'dispensada',
    },
      h('div.n3a-duv-perm-cab',
        h('strong.mono', nomeInicial),
        h('span.selo', 'Dispensada')));
  }

  const cofres = cofresInfo.lista || [];
  const cofrePadrao = escolherCofrePadrao(cofres, cofresInfo.preferidoId, pedido && (pedido.cofre_sugerido_id || pedido.cofre_sugerido));
  let cofreSelId = cofrePadrao ? txt(cofrePadrao.id) : '';
  const cofreAtual = () => cofres.find((c) => txt(c.id) === cofreSelId) || cofrePadrao || null;

  const campoNome = modo === 'manual'
    ? h('input.campo.mono', {
      type: 'text',
      value: nomeInicial,
      maxlength: '64',
      placeholder: 'Ex.: STRIPE_TEST_SECRET_KEY',
      'aria-label': 'Nome da credencial no cofre',
      'data-campo': 'duvida-chave-nome',
      autocomplete: 'off',
      spellcheck: 'false',
    })
    : null;

  const placeholderValor = (c) => (c && c.provedor === 'proton_pass'
    ? (nomeInicial ? `Cole o segredo de ${nomeInicial} (salva no Proton Pass) ou pass://…` : 'Cole o segredo (salva no Proton Pass) ou pass://<Cofre>/<Item>/<Campo>')
    : (nomeInicial ? `Cole o valor secreto de ${nomeInicial}` : 'Cole aqui o token ou chave secreta'));

  const campoValor = h('input.campo.mono', {
    type: 'password',
    maxlength: '16384',
    placeholder: placeholderValor(cofreAtual()),
    'aria-label': nomeInicial ? `Valor secreto de ${nomeInicial}` : 'Valor secreto da credencial',
    'data-campo': 'duvida-chave-valor',
    autocomplete: 'new-password',
    spellcheck: 'false',
  });

  const btVer = botao('', {
    classe: 'fantasma icone',
    icone: 'olho',
    rotuloAria: 'Mostrar valor enquanto digita',
    'aria-pressed': 'false',
    'data-acao': 'duvida-chave-ver',
  }, () => {
    const tipoAtual = campoValor.type || campoValor.getAttribute('type');
    const vis = tipoAtual === 'text';
    const prox = vis ? 'password' : 'text';
    campoValor.type = prox;
    campoValor.setAttribute('type', prox);
    btVer.setAttribute('aria-pressed', vis ? 'false' : 'true');
    btVer.setAttribute('aria-label', vis ? 'Mostrar valor enquanto digita' : 'Ocultar valor');
  });

  const ehProtonAtual = () => Boolean(cofreAtual() && cofreAtual().provedor === 'proton_pass');

  const alvosDeclarados = pedido && Array.isArray(pedido.alvos) && pedido.alvos.length
    ? pedido.alvos.map((a) => txt(a)).filter(Boolean)
    : [];
  const alvosPadrao = alvosDeclarados.length
    ? alvosDeclarados
    : (pedido
      ? extrairAlvosSugeridos(
        `${txt(pedido.pra)}\n${txt(pedido.onde)}\n${textoDuvida}`,
        linkSeguro ? [linkSeguro.href] : [],
      )
      : (sugestao && Array.isArray(sugestao.alvos) ? sugestao.alvos : []));

  let modoUsoSel = detectarModoUsoSugerido(
    `${txt(pedido && pedido.servico)}\n${txt(pedido && pedido.onde)}\n${txt(pedido && pedido.pra)}\n${textoDuvida}`,
    nomeInicial,
    pedido,
  );

  const blocoValorSimples = h('label.n3a-campo',
    h('span', 'Valor secreto (vai cifrado direto pro cofre, sem ir pro chat)'),
    h('div.n3a-seg-valor-linha', campoValor, btVer));
  const caixaValorOuCampos = h('div.n3a-duv-chave-grade', { 'data-slot-campos': '1' });
  let camposAtivos = [];
  const inputsCampos = new Map();

  const montarCamposDinamicos = () => {
    const novos = resolverCamposFormulario(pedido, modoUsoSel);
    const valoresPrev = {};
    for (const [k, objIn] of inputsCampos.entries()) {
      valoresPrev[k] = objIn.input.value;
    }
    if (!Object.keys(valoresPrev).length && campoValor.value) {
      valoresPrev.senha = campoValor.value;
    }
    camposAtivos = novos;
    inputsCampos.clear();
    if (!novos.length) {
      if (!campoValor.value && valoresPrev.senha) campoValor.value = valoresPrev.senha;
      limpar(caixaValorOuCampos, blocoValorSimples);
      return;
    }
    const linhas = novos.map((def) => {
      const mascarar = def.tipo === 'senha' || def.tipo === 'totp' || def.secreto !== false;
      const tipoInput = def.tipo === 'multilinha'
        ? 'textarea'
        : (mascarar ? 'password' : (def.tipo === 'email' ? 'email' : 'text'));
      const valInicial = valoresPrev[def.chave] || '';
      const ph = def.dica || (ehProtonAtual()
        ? `${def.rotulo} (ou pass://…)`
        : (mascarar ? `Informe ${def.rotulo.toLowerCase()}` : `Digite ${def.rotulo.toLowerCase()}`));
      const inp = tipoInput === 'textarea'
        ? h('textarea.campo.mono', {
          rows: '3',
          maxlength: '16384',
          placeholder: ph,
          'aria-label': def.rotulo,
          'data-campo-declarado': def.chave,
          autocomplete: 'off',
          spellcheck: 'false',
        })
        : h('input.campo.mono', {
          type: tipoInput,
          value: valInicial,
          maxlength: '16384',
          placeholder: ph,
          'aria-label': def.rotulo,
          'data-campo-declarado': def.chave,
          ...(def.chave === 'senha' ? { 'data-campo': 'duvida-chave-valor' } : {}),
          autocomplete: mascarar ? 'new-password' : 'off',
          spellcheck: 'false',
        });
      if (tipoInput === 'textarea') inp.value = valInicial;
      let btOlho = null;
      if (mascarar && tipoInput !== 'textarea') {
        btOlho = botao('', {
          classe: 'fantasma icone',
          icone: 'olho',
          rotuloAria: `Mostrar ${def.rotulo}`,
          'aria-pressed': 'false',
          'data-acao': `duvida-campo-ver-${def.chave}`,
        }, () => {
          const vis = (inp.type || inp.getAttribute('type')) === 'text';
          const prox = vis ? 'password' : 'text';
          inp.type = prox;
          inp.setAttribute('type', prox);
          btOlho.setAttribute('aria-pressed', vis ? 'false' : 'true');
        });
      }
      inputsCampos.set(def.chave, { def, input: inp, btOlho });
      return h('label.n3a-campo',
        h('span', `${def.rotulo}${def.obrigatorio ? '' : ' (opcional)'}`),
        btOlho ? h('div.n3a-seg-valor-linha', inp, btOlho) : inp);
    });
    limpar(caixaValorOuCampos, h('div.n3a-duv-chave-grade', { 'data-campos-declarados': '1' }, ...linhas));
  };

  const selModo = h('select.campo.n3a-duv-perm-sel', {
    'aria-label': 'Modo de uso',
    'data-campo': 'duvida-chave-modo',
    on: {
      change: (e) => {
        modoUsoSel = e.target.value;
        montarCamposDinamicos();
      },
    },
  }, Object.entries(MODOS_CHAVE_INLINE).map(([k, spec]) => (
    h('option', { value: k, selected: k === modoUsoSel }, spec.rotulo)
  )));
  selModo.value = modoUsoSel;
  montarCamposDinamicos();

  const caixaProtonLista = h('div.apoio', { hidden: true, 'data-lista-proton': '1' });
  const carregarListaProton = async (forcar = false) => {
    const c = cofreAtual();
    if (!c || c.provedor !== 'proton_pass') return;
    caixaProtonLista.hidden = false;
    const chaveCache = txt(c.id);
    const agoraMs = Date.now();
    const emCacheCliente = !forcar && cacheItensProton.get(chaveCache);
    if (!emCacheCliente || agoraMs - emCacheCliente.em >= CACHE_PROTON_TTL_MS) {
      limpar(caixaProtonLista, 'Carregando metadados do Proton Pass…');
    }
    try {
      let todos;
      if (emCacheCliente && agoraMs - emCacheCliente.em < CACHE_PROTON_TTL_MS) {
        todos = emCacheCliente.itens;
      } else {
        const qs = forcar ? '?atualizar=1' : '';
        const { dados } = await (ctx.chamarImpl || chamar)(`/api/v1/conexoes/cofres/${enc(c.id)}/itens${qs}`);
        todos = Array.isArray(dados && dados.itens) ? dados.itens : [];
        cacheItensProton.set(chaveCache, { em: Date.now(), itens: todos });
      }
      if (!todos.length) {
        const btRec = botao('Atualizar', { classe: 'fantasma pequeno', 'data-acao': 'duvida-chave-proton-atualizar' }, () => carregarListaProton(true));
        limpar(caixaProtonLista, h('div.acoes', h('span', 'Nenhum item encontrado nos cofres visíveis deste token.'), btRec));
        return;
      }
      const termosSug = sugerirTermosFiltroProton(nomeInicial, pedido && pedido.servico, alvosPadrao);
      let filtroInicial = '';
      for (const t of termosSug) {
        if (filtrarItensProton(todos, t).length > 0) {
          filtroInicial = t;
          break;
        }
      }
      let filtrados = filtrarItensProton(todos, filtroInicial);
      let idxItem = 0;
      let campoSel = 'password';

      const selCampo = h('select.campo.n3a-duv-perm-sel', {
        'aria-label': 'Campo do item no Proton Pass',
        'data-campo': 'duvida-chave-proton-campo',
        on: { change: (e) => { campoSel = e.target.value; } },
      });
      const selItem = h('select.campo.n3a-duv-perm-sel', {
        'aria-label': 'Item no Proton Pass',
        'data-campo': 'duvida-chave-proton-item',
        on: {
          change: (e) => {
            idxItem = Number(e.target.value) || 0;
            atualizarCamposItem();
          },
        },
      });
      const resumoCont = h('span.apoio', { 'data-proton-contagem': '1' });

      const atualizarCamposItem = () => {
        const it = filtrados[idxItem] || null;
        const campos = it && Array.isArray(it.campos) && it.campos.length ? it.campos : ['password'];
        campoSel = campos.includes('password') ? 'password' : campos[0];
        limpar(selCampo, ...campos.map((cp) => h('option', { value: cp, selected: cp === campoSel }, cp)));
        selCampo.value = campoSel;
      };

      const redesenharOpcoes = (q) => {
        filtrados = filtrarItensProton(todos, q);
        idxItem = 0;
        const visiveis = filtrados.slice(0, MAX_OPCOES_PROTON);
        if (!visiveis.length) {
          limpar(selItem, h('option', { value: '' }, 'Nenhum item encontrado para esse filtro'));
          selItem.value = '';
          btUsar.disabled = true;
          resumoCont.textContent = `0 de ${todos.length} itens`;
        } else {
          limpar(selItem, ...visiveis.map((it, i) => (
            h('option', { value: String(i), selected: i === 0 }, `${txt(it.cofre)} / ${txt(it.titulo)} (${txt(it.tipo, 'item')})`)
          )));
          selItem.value = '0';
          btUsar.disabled = false;
          resumoCont.textContent = filtrados.length > MAX_OPCOES_PROTON
            ? `Mostrando ${MAX_OPCOES_PROTON} de ${filtrados.length} (${todos.length} no cofre) — refine o filtro`
            : `${filtrados.length} de ${todos.length} itens`;
        }
        atualizarCamposItem();
      };

      const inpFiltro = h('input.campo', {
        type: 'search',
        value: filtroInicial,
        placeholder: 'Filtrar por site, título ou cofre…',
        'aria-label': 'Filtrar itens no Proton Pass',
        'data-campo': 'duvida-chave-proton-filtro',
        autocomplete: 'off',
        on: { input: (e) => redesenharOpcoes(e.target.value) },
      });

      const btUsar = botao('Usar referência', {
        classe: 'pequeno',
        'data-acao': 'duvida-chave-proton-usar',
      }, () => {
        const it = filtrados[idxItem];
        if (!it) return;
        const cofreRef = txt(it.cofre) || txt(it.share_id);
        const itemRef = txt(it.titulo) || txt(it.item_id);
        if (txt(it.tipo) === 'login' && modoUsoSel !== 'senha') {
          modoUsoSel = 'senha';
          selModo.value = 'senha';
          montarCamposDinamicos();
        }
        if (camposAtivos.length > 0) {
          const mapeados = mapearCamposProton(it, camposAtivos, campoSel);
          const chavesPreenchidas = [];
          for (const [k, refVal] of Object.entries(mapeados)) {
            const slot = inputsCampos.get(k);
            if (!slot) continue;
            slot.input.value = refVal;
            if ((slot.input.type || slot.input.getAttribute('type')) === 'password') {
              slot.input.type = 'text';
              slot.input.setAttribute('type', 'text');
              if (slot.btOlho) slot.btOlho.setAttribute('aria-pressed', 'true');
            }
            chavesPreenchidas.push(k);
          }
          avisar(`Campos vinculados do Proton Pass (${txt(it.titulo)}: ${chavesPreenchidas.join(', ')}). Clique em Guardar no cofre.`);
        } else {
          campoValor.value = `pass://${cofreRef}/${itemRef}/${campoSel}`;
          campoValor.type = 'text';
          campoValor.setAttribute('type', 'text');
          btVer.setAttribute('aria-pressed', 'true');
          avisar(`Referência preenchida (${txt(it.titulo)} · ${campoSel}). Clique em Guardar no cofre.`);
        }
        if (!campoAlvos.value.trim() && Array.isArray(it.urls) && it.urls.length) {
          const origs = parsearAlvosEntrada(it.urls.join(', ')).filter((u) => u.startsWith('https://'));
          if (origs.length) campoAlvos.value = origs.join(', ');
        }
      });

      const btRecarregar = botao('Atualizar', {
        classe: 'fantasma pequeno',
        'data-acao': 'duvida-chave-proton-atualizar',
      }, () => carregarListaProton(true));

      redesenharOpcoes(filtroInicial);
      limpar(
        caixaProtonLista,
        h('div.n3a-duv-chave-grade',
          inpFiltro,
          h('div.acoes', resumoCont, btRecarregar),
          h('div.acoes', selItem, selCampo, btUsar)),
      );
    } catch (e) {
      limpar(caixaProtonLista, mensagemAmigavel(e));
    }
  };
  const btBuscarProton = botao('Buscar no Proton Pass', {
    classe: 'fantasma pequeno',
    'data-acao': 'duvida-chave-proton-buscar',
  }, () => carregarListaProton(false));

  const blocoProton = h('div.n3a-duv-proton-busca', { hidden: !ehProtonAtual() },
    h('div.acoes', btBuscarProton),
    caixaProtonLista);

  const selCofre = h('select.campo.n3a-duv-perm-sel', {
    'aria-label': 'Cofre de destino',
    'data-campo': 'duvida-chave-cofre',
    on: {
      change: (e) => {
        cofreSelId = e.target.value;
        campoValor.placeholder = placeholderValor(cofreAtual());
        const ehP = ehProtonAtual();
        blocoProton.hidden = !ehP;
        if (!ehP) caixaProtonLista.hidden = true;
      },
    },
  }, cofres.length
    ? cofres.map((c) => {
      const nome = txt(c.nome, txt(c.id));
      const rotulo = c.provedor === 'proton_pass' && !/proton/i.test(nome) ? `${nome} · Proton Pass` : nome;
      return h('option', { value: txt(c.id), selected: txt(c.id) === cofreSelId }, rotulo);
    })
    : [h('option', { value: '' }, 'Nenhum cofre disponível')]);

  const campoAlvos = h('input.campo.mono', {
    type: 'text',
    value: alvosPadrao.join(', '),
    maxlength: '600',
    placeholder: 'Ex.: origem https://… permitida (opcional)',
    'aria-label': 'Alvos permitidos (opcional)',
    'data-campo': 'duvida-chave-alvos',
    autocomplete: 'off',
    spellcheck: 'false',
  });

  const erroEl = h('div.alerta', { role: 'alert', hidden: true });
  const btGuardar = botao('Guardar no cofre', {
    classe: 'primario pequeno',
    icone: 'cadeado',
    'data-acao': 'duvida-chave-guardar',
  }, async () => {
    erroEl.hidden = true;
    btGuardar.disabled = true;
    if (btDisp) btDisp.disabled = true;
    const camposColetados = {};
    let valor = '';
    if (camposAtivos.length > 0) {
      for (const def of camposAtivos) {
        const slot = inputsCampos.get(def.chave);
        const val = slot ? String(slot.input.value || '') : '';
        if (def.obrigatorio && !val.trim()) {
          erroEl.hidden = false;
          erroEl.textContent = `Preencha o campo obrigatório "${def.rotulo}".`;
          btGuardar.disabled = false;
          if (btDisp) btDisp.disabled = false;
          return;
        }
        if (val.trim()) camposColetados[def.chave] = val;
      }
      valor = valorPrincipalDe('', camposColetados);
    } else {
      valor = campoValor.value;
    }
    try {
      const res = modo === 'pedido'
        ? await guardarPedidoChaveNaDuvida(pedido, {
          valor,
          campos: Object.keys(camposColetados).length ? camposColetados : null,
          cofre: cofreAtual(),
          modoUso: modoUsoSel,
          alvos: campoAlvos.value,
          chamarImpl: ctx.chamarImpl || chamar,
          obterDesafioImpl: ctx.obterDesafioImpl || null,
        })
        : await criarChaveNaDuvida({
          nome: campoNome ? campoNome.value : nomeInicial,
          valor,
          campos: Object.keys(camposColetados).length ? camposColetados : null,
          cofre: cofreAtual(),
          modoUso: modoUsoSel,
          alvos: campoAlvos.value,
          chamarImpl: ctx.chamarImpl || chamar,
          obterDesafioImpl: ctx.obterDesafioImpl || null,
        });
      if (res.cancelado) return;
      if (!res.ok) {
        erroEl.hidden = false;
        erroEl.textContent = res.erro || 'Não foi possível guardar no cofre.';
        return;
      }
      campoValor.value = '';
      for (const slot of inputsCampos.values()) slot.input.value = '';
      const nomeSalvo = (res.chave && res.chave.nome) || res.nome || nomeInicial;
      estadoLocalChave.set(chaveEstado, {
        estado: 'guardada',
        nome: nomeSalvo,
        sufixo: res.chave && res.chave.sufixo_mascarado ? res.chave.sufixo_mascarado : '',
        campos: res.camposNomes || [],
        alvos: res.alvos || [],
        aviso: res.avisoAlvos || '',
      });
      avisar(res.avisoAlvos
        ? `${nomeSalvo} guardada no cofre (confira os alvos).`
        : `${nomeSalvo} guardada no cofre com segurança.`, Boolean(res.avisoAlvos));
      if (typeof ctx.aoChaveGuardada === 'function') ctx.aoChaveGuardada(nomeSalvo);
      redesenhar();
    } catch (e) {
      erroEl.hidden = false;
      erroEl.textContent = mensagemAmigavel(e);
    } finally {
      btGuardar.disabled = false;
      if (btDisp) btDisp.disabled = false;
    }
  });

  const btDisp = modo === 'pedido'
    ? botao('Agora não', { classe: 'fantasma pequeno', 'data-acao': 'duvida-chave-dispensar' }, async () => {
      erroEl.hidden = true;
      btDisp.disabled = true;
      btGuardar.disabled = true;
      try {
        await (ctx.chamarImpl || chamar)(`/api/v1/conexoes/chaves/pedidos/${enc(pedido.id)}/dispensar`, {
          metodo: 'POST',
          corpo: {},
          chave: novaChave(),
        });
        cachePedidos.em = 0;
        estadoLocalChave.set(chaveEstado, { estado: 'dispensada' });
        avisar(`Pedido de ${nomeInicial} dispensado.`);
        redesenhar();
      } catch (e) {
        erroEl.hidden = false;
        erroEl.textContent = mensagemAmigavel(e);
      } finally {
        btDisp.disabled = false;
        btGuardar.disabled = false;
      }
    })
    : null;

  return h('div.n3a-duv-perm.n3a-duv-chave-item', {
    'data-duvida-chave': chaveEstado,
    'data-duvida-chave-modo': modo,
    'data-duvida-chave-estado': 'pendente',
  },
    h('div.n3a-duv-perm-cab',
      h('strong.mono', nomeInicial || 'Nova credencial no cofre'),
      pedido && pedido.servico ? h('span.selo', txt(pedido.servico)) : null,
      linkSeguro ? h('a.botao.fantasma.pequeno', {
        href: linkSeguro.href,
        target: '_blank',
        rel: 'noopener noreferrer',
      }, 'Abrir onde pegar') : null),
    pedido && pedido.pra ? h('p.apoio.n3a-duv-perm-desc', txt(pedido.pra)) : null,
    h('div.n3a-duv-chave-grade',
      campoNome ? h('label.n3a-campo', h('span', 'Nome no cofre'), campoNome) : null,
      caixaValorOuCampos,
      blocoProton,
      h('div.n3a-duv-chave-linha2',
        h('label.n3a-campo', h('span', 'Cofre'), selCofre),
        h('label.n3a-campo', h('span', 'Modo de uso'), selModo),
        h('label.n3a-campo', h('span', 'Alvos permitidos (opcional)'), campoAlvos))),
    h('div.acoes.n3a-duv-perm-acoes', btGuardar, btDisp),
    erroEl);
}

/**
 * Monta ou atualiza o bloco `.n3a-duv-chaves` dentro de um cartão de dúvida (`article.duvida`)
 * quando houver pedido de chave vinculado ou menção de credencial no texto da dúvida.
 */
export async function sincronizarChavesNaDuvida(art, d, ctx = {}) {
  garantirEscutas();
  if (!art || typeof art.querySelector !== 'function' || !d) return 0;
  const antiga = Boolean(d.respondida || (d.estado && d.estado !== 'aberta'));
  if (antiga || !souPessoa() || !podeEscrever()) {
    const slotAnt = art.querySelector('.n3a-duv-chaves');
    if (slotAnt) slotAnt.remove();
    return 0;
  }

  const chamarImpl = ctx.chamarImpl || chamar;
  const pedidos = Array.isArray(ctx.pedidosPendentes)
    ? ctx.pedidosPendentes
    : await obterPedidosPendentes(chamarImpl);
  if (!art.isConnected && !ctx.permitirDesconectado) return 0;

  const vinculados = combinarPedidosComDuvida(d, pedidos, ctx.sessaoId || '');
  const sugestao = vinculados.length ? null : detectarCredencialNoTexto(d);
  if (!vinculados.length && !sugestao) {
    const slotAnt = art.querySelector('.n3a-duv-chaves');
    if (slotAnt) slotAnt.remove();
    return 0;
  }

  const cofresInfo = ctx.cofresInfo || await obterCofresElegiveis(chamarImpl);
  if (!art.isConnected && !ctx.permitirDesconectado) return 0;

  const chaveIds = vinculados.length
    ? vinculados.map((p) => `ped:${p.id}:${(estadoLocalChave.get(`ped:${p.id}`) || {}).estado || 'pendente'}`).join('|')
    : `man:${d.id}:${sugestao.nomeSugerido}:${(estadoLocalChave.get(`man:${d.id}`) || {}).estado || 'pendente'}`;
  const assin = `${chaveIds}|c:${(cofresInfo.lista || []).map((c) => c.id).join(',')}`;

  let slot = art.querySelector('.n3a-duv-chaves');
  const focado = typeof document !== 'undefined' && document.activeElement && slot && slot.contains(document.activeElement);
  if (slot && (focado || slot.getAttribute('data-n3a-chaves-assin') === assin)) {
    return vinculados.length || 1;
  }

  if (!slot) {
    slot = h('section.n3a-duv-perms.n3a-duv-chaves', {
      'aria-label': 'Inserir credencial no cofre nesta dúvida',
      'data-n3a-chaves': '1',
    });
    const ancora = art.querySelector('.n3a-duv-acoes-subidas')
      || art.querySelector('.n3a-duv-perms:not(.n3a-duv-chaves)')
      || art.querySelector('.duv-contexto')
      || art.querySelector('.duv-pergunta')
      || art.querySelector('.perm-cab');
    if (ancora && typeof ancora.after === 'function') ancora.after(slot);
    else art.append(slot);
  }
  slot.setAttribute('data-n3a-chaves-assin', assin);

  const redesenhar = () => {
    slot.removeAttribute('data-n3a-chaves-assin');
    sincronizarChavesNaDuvida(art, d, ctx);
  };
  const textoDuvida = textoCompletoDuvida(d);
  const titulo = vinculados.length > 1
    ? `Credenciais pedidas nesta dúvida (${vinculados.length})`
    : (vinculados.length === 1 ? 'Credencial pedida nesta dúvida' : 'Guardar credencial no cofre direto por aqui');

  const cartoes = vinculados.length
    ? vinculados.map((p) => construirCartaoInline({
      chaveEstado: `ped:${p.id}`,
      modo: 'pedido',
      pedido: p,
      textoDuvida,
      cofresInfo,
      ctx,
      redesenhar,
    }))
    : [construirCartaoInline({
      chaveEstado: `man:${d.id}`,
      modo: 'manual',
      sugestao,
      textoDuvida,
      cofresInfo,
      ctx,
      redesenhar,
    })];

  limpar(slot, h('div.n3a-duv-perms-tit', titulo), ...cartoes);
  return cartoes.length;
}
