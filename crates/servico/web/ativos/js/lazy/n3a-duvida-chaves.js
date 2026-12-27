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

const CACHE_TTL_MS = 20_000;
const estadoLocalChave = new Map();
let cachePedidos = { em: 0, lista: [], promessa: null };
let cacheCofres = { em: 0, lista: [], preferidoId: '', promessa: null };
let escutasLigadas = false;

function garantirEscutas() {
  if (escutasLigadas) return;
  escutasLigadas = true;
  const limparCaches = () => {
    estadoLocalChave.clear();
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

async function aplicarAlvosNaChave({ chaveId, escopo, alvos, chamarImpl, obterDesafio }) {
  if (!chaveId || !alvos.length) return { ok: true, pulado: true };
  const alvosOrdenados = [...alvos].sort();
  const alvo = {
    chave_id: chaveId,
    tipo: 'api',
    uso: 'intermediado',
    alvos: alvosOrdenados,
    area_id: null,
  };
  const tipoDesafio = escopo === 'pessoal' ? 'titular_reauth' : 'admin_nivel3';
  const desafio = await obterDesafio(tipoDesafio, {
    acao_codigo: 'conexoes.chaves.modelo',
    alvo,
  });
  if (!desafio) return { ok: false, motivo: 'Confirmação cancelada ao configurar alvos.' };
  await chamarImpl(`/api/v1/conexoes/chaves/${enc(chaveId)}/modelo`, {
    metodo: 'PUT',
    corpo: { tipo: 'api', uso: 'intermediado', alvos: alvosOrdenados, area_id: null, desafio_id: desafio },
    chave: novaChave(),
  });
  return { ok: true };
}

/**
 * Executa o fluxo completo de guardar um `chaves_pedidos` (+ alvos permitidos, se informados).
 */
export async function guardarPedidoChaveNaDuvida(pedido, {
  valor,
  cofre,
  alvos = [],
  chamarImpl = chamar,
  obterDesafioImpl = null,
} = {}) {
  const v = String(valor || '');
  if (!v.trim()) return { ok: false, erro: 'Informe o valor da credencial.' };
  if (!cofre || !cofre.id) return { ok: false, erro: 'Escolha um cofre de destino.' };
  const obterDesafio = obterDesafioImpl || (await import('./n4t-desafio.js')).obterDesafio;
  const tipoDesafio = pedido.app_slug ? 'admin_nivel3' : 'titular_reauth';
  const desafio = await obterDesafio(tipoDesafio, {
    acao_codigo: 'conexoes.chaves.pedidos.guardar',
    alvo: { pedido_id: txt(pedido.id), cofre_id: txt(cofre.id) },
  });
  if (!desafio) return { ok: false, cancelado: true };
  const resp = await chamarImpl(`/api/v1/conexoes/chaves/pedidos/${enc(pedido.id)}/guardar`, {
    metodo: 'POST',
    corpo: { valor: v, cofre_id: txt(cofre.id), desafio_id: desafio },
    chave: novaChave(),
  });
  const chaveMeta = resp && resp.dados && resp.dados.chave ? resp.dados.chave : null;
  const alvosLimpos = parsearAlvosEntrada(Array.isArray(alvos) ? alvos.join(', ') : alvos);
  let avisoAlvos = '';
  if (alvosLimpos.length && chaveMeta && chaveMeta.id) {
    try {
      const rMod = await aplicarAlvosNaChave({
        chaveId: chaveMeta.id,
        escopo: txt(chaveMeta.escopo, cofre.escopo || 'pessoal'),
        alvos: alvosLimpos,
        chamarImpl,
        obterDesafio,
      });
      if (!rMod.ok) avisoAlvos = rMod.motivo || 'Chave salva, mas os alvos não foram aplicados.';
    } catch (e) {
      avisoAlvos = `Chave salva, mas falhou ao aplicar alvos: ${mensagemAmigavel(e)}`;
    }
  }
  cachePedidos.em = 0;
  return { ok: true, chave: chaveMeta, alvos: alvosLimpos, avisoAlvos };
}

/**
 * Cria diretamente uma chave no cofre (quando não há `chaves_pedidos` pendente) + aplica alvos.
 */
export async function criarChaveNaDuvida({
  nome,
  valor,
  cofre,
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
  const v = String(valor || '');
  if (!v.trim()) return { ok: false, erro: 'Informe o valor da credencial.' };
  if (!cofre || !cofre.id) return { ok: false, erro: 'Escolha um cofre de destino.' };
  const escopo = txt(cofre.escopo, 'pessoal');
  const dono_ou_app_id = escopo === 'pessoal'
    ? (txt(estado.eu && estado.eu.pessoa) || null)
    : (escopo === 'restrito' ? txt(cofre.id) : null);
  const obterDesafio = obterDesafioImpl || (await import('./n4t-desafio.js')).obterDesafio;
  const tipoDesafio = escopo === 'pessoal' ? 'titular_reauth' : 'admin_nivel3';
  const desafio = await obterDesafio(tipoDesafio, {
    acao_codigo: 'conexoes.chaves.criar',
    alvo: { nome: nomeOk, escopo, cofre_id: txt(cofre.id), dono_ou_app_id },
  });
  if (!desafio) return { ok: false, cancelado: true };
  const corpo = {
    nome: nomeOk,
    escopo,
    cofre_id: txt(cofre.id),
    ...(dono_ou_app_id ? { dono_ou_app_id } : {}),
    valor: v,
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
  const alvosLimpos = parsearAlvosEntrada(Array.isArray(alvos) ? alvos.join(', ') : alvos);
  let avisoAlvos = '';
  if (alvosLimpos.length && chaveMeta && chaveMeta.id) {
    try {
      const rMod = await aplicarAlvosNaChave({
        chaveId: chaveMeta.id,
        escopo,
        alvos: alvosLimpos,
        chamarImpl,
        obterDesafio,
      });
      if (!rMod.ok) avisoAlvos = rMod.motivo || 'Chave salva, mas os alvos não foram aplicados.';
    } catch (e) {
      avisoAlvos = `Chave salva, mas falhou ao aplicar alvos: ${mensagemAmigavel(e)}`;
    }
  }
  return { ok: true, nome: nomeOk, chave: chaveMeta, alvos: alvosLimpos, avisoAlvos };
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

  const selCofre = h('select.campo.n3a-duv-perm-sel', {
    'aria-label': 'Cofre de destino',
    'data-campo': 'duvida-chave-cofre',
    on: {
      change: (e) => {
        cofreSelId = e.target.value;
        campoValor.placeholder = placeholderValor(cofreAtual());
      },
    },
  }, cofres.length
    ? cofres.map((c) => {
      const nome = txt(c.nome, txt(c.id));
      const rotulo = c.provedor === 'proton_pass' && !/proton/i.test(nome) ? `${nome} · Proton Pass` : nome;
      return h('option', { value: txt(c.id), selected: txt(c.id) === cofreSelId }, rotulo);
    })
    : [h('option', { value: '' }, 'Nenhum cofre disponível')]);

  const alvosPadrao = pedido
    ? extrairAlvosSugeridos(`${txt(pedido.pra)}\n${textoDuvida}`, pedido.onde ? [pedido.onde] : [])
    : (sugestao && Array.isArray(sugestao.alvos) ? sugestao.alvos : []);

  const campoAlvos = h('input.campo.mono', {
    type: 'text',
    value: alvosPadrao.join(', '),
    maxlength: '600',
    placeholder: 'Ex.: origem de destino permitida (opcional)',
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
    const valor = campoValor.value;
    try {
      const res = modo === 'pedido'
        ? await guardarPedidoChaveNaDuvida(pedido, {
          valor,
          cofre: cofreAtual(),
          alvos: campoAlvos.value,
          chamarImpl: ctx.chamarImpl || chamar,
          obterDesafioImpl: ctx.obterDesafioImpl || null,
        })
        : await criarChaveNaDuvida({
          nome: campoNome ? campoNome.value : nomeInicial,
          valor,
          cofre: cofreAtual(),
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
      const nomeSalvo = (res.chave && res.chave.nome) || res.nome || nomeInicial;
      estadoLocalChave.set(chaveEstado, {
        estado: 'guardada',
        nome: nomeSalvo,
        sufixo: res.chave && res.chave.sufixo_mascarado ? res.chave.sufixo_mascarado : '',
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
      h('label.n3a-campo',
        h('span', 'Valor secreto (vai cifrado direto pro cofre, sem ir pro chat)'),
        h('div.n3a-seg-valor-linha', campoValor, btVer)),
      h('div.n3a-duv-chave-linha2',
        h('label.n3a-campo', h('span', 'Cofre'), selCofre),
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
