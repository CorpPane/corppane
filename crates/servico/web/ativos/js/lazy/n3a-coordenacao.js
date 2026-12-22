// Fatia R · coordenação no Por ti: quando a conversa coordenadora de um pedido cai com colegas
// ainda trabalhando, retornos guardados ou passagem de bastão (`fluxo.coordenacao` de cada item de
// GET /api/orq/estado; contrato em crates/regras/src/fluxo.rs, CoordenacaoFluxo, camelCase).
// Faixa calma com o resumo, nota "Continuou da conversa #ID" e, só em `precisa_acao`, o botão
// "Continuar em nova conversa" → POST /api/orq/itens/{id}/retomar { novaConversa: true }
// (CorpoRetomadaManual, crates/servico/src/nucleo_rotas_no.rs).
// Lazy: só n3a-porti.js importa. CSP C-8 / Trusted Types: só h() e textContent, sem estilo inline.

import { h, botao } from '../dom.js';
import { api, chamar, novaChave, enc, ErroApi, mensagemAmigavel } from '../api.js';
import { estado, emitir, podeEscrever } from '../estado.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { txt } from '../util.js';

export const ESTADOS_RECUPERACAO = ['ok', 'tentando', 'precisa_acao'];

const inteiro = (v) => Math.max(0, Math.floor(Number(v) || 0));
const textoLimpo = (v) => (typeof v === 'string' ? v.trim() : '');

/** `fluxo.coordenacao` normalizado, ou null quando não há nada a mostrar. */
export function coordenacaoDe(item) {
  const c = item && item.fluxo && item.fluxo.coordenacao;
  if (!c || typeof c !== 'object') return null;
  const rec = Number(c.recuperadaDeId);
  return {
    maeComErro: c.maeComErro === true,
    delegadosAtivos: inteiro(c.delegadosAtivos),
    retornosPendentes: inteiro(c.retornosPendentes),
    motivoMae: textoLimpo(c.motivoMae),
    motivoAcao: textoLimpo(c.motivoAcao),
    recuperadaDeId: Number.isInteger(rec) && rec > 0 ? rec : null,
    recuperacaoEstado: ESTADOS_RECUPERACAO.includes(c.recuperacaoEstado) ? c.recuperacaoEstado : '',
  };
}

export const textoColegas = (n) => `${n} ${n === 1 ? 'colega segue trabalhando' : 'colegas seguem trabalhando'}`;
export const textoRetornos = (n) => `${n} ${n === 1 ? 'retorno guardado' : 'retornos guardados'}`;

/** Título da faixa: colegas > retornos guardados > só o erro. Sem erro na mãe: '' (exceto precisa_acao). */
export function tituloFaixa(c) {
  if (!c) return '';
  if (c.maeComErro) {
    if (c.delegadosAtivos > 0) return `Coordenadora com erro · ${textoColegas(c.delegadosAtivos)}`;
    if (c.retornosPendentes > 0) return `Coordenadora com erro · ${textoRetornos(c.retornosPendentes)}`;
    return 'Coordenadora com erro';
  }
  if (c.recuperacaoEstado === 'precisa_acao') {
    return c.retornosPendentes > 0 ? `${textoRetornos(c.retornosPendentes)} · precisa de ti` : 'A coordenação precisa de ti';
  }
  return '';
}

/** Linhas de apoio, na ordem em que a faixa mostra. */
export function detalhesFaixa(c) {
  if (!c) return [];
  const out = [];
  if (c.maeComErro && c.delegadosAtivos > 0 && c.retornosPendentes > 0) out.push(`${textoRetornos(c.retornosPendentes)} para juntar.`);
  if (c.recuperacaoEstado === 'tentando') out.push('Passando para uma conversa nova…');
  else if (c.recuperacaoEstado === 'precisa_acao') {
    out.push(c.delegadosAtivos > 0
      ? 'Os colegas seguem normalmente. Continue numa conversa nova para receber os retornos.'
      : c.retornosPendentes > 0
        ? 'Continue numa conversa nova para juntar os retornos guardados.'
        : 'Continue numa conversa nova para seguir com este pedido.');
  }
  return out;
}

export const notaRecuperada = (c) => (c && c.recuperadaDeId ? `Continuou da conversa #${c.recuperadaDeId} · delegados preservados` : '');

/** A faixa aparece com título ou com a nota de passagem de bastão. */
export const temFaixa = (c) => !!(c && (tituloFaixa(c) || notaRecuperada(c)));

/** O botão só existe quando a recuperação pede a pessoa. */
export const mostraBotao = (c) => !!(c && c.recuperacaoEstado === 'precisa_acao');

/** Corpo do POST /api/orq/itens/{id}/retomar (CorpoRetomadaManual: alias `novaConversa`). */
export const corpoRetomar = () => ({ novaConversa: true });
export const caminhoRetomar = (id) => `/api/orq/itens/${enc(id)}/retomar`;

/** Erro do retomar em linguagem de produto (recusa_para_erro esconde o texto dos 5xx). */
export function mensagemRetomar(e) {
  if (!(e instanceof ErroApi) || e.rede || e.status === 401 || e.status === 429) return mensagemAmigavel(e);
  if (e.status === 403) return 'Só quem opera esta área pode continuar este pedido.';
  if (e.status === 404) return 'Este pedido não está mais aqui. Ele pode ter sido apagado ou mudado de área.';
  if (e.status === 409) return textoLimpo(e.message) || 'O pedido mudou enquanto isso. Atualize e tente de novo.';
  if (e.status === 503) return 'Continuar em conversa nova não está disponível neste servidor agora.';
  if (e.status >= 500) return 'Não deu para abrir a conversa nova agora. Tente de novo em instantes.';
  return textoLimpo(e.message) || 'Não deu para continuar este pedido.';
}

/** Itens do /api/orq/estado com faixa a mostrar, na ordem do servidor. */
export function itensComCoordenacao(orq) {
  const itens = orq && Array.isArray(orq.itens) ? orq.itens : [];
  return itens.filter((it) => it && it.id !== undefined && temFaixa(coordenacaoDe(it)));
}

// envio e erro por item: sobrevivem às renderizações do Por ti
const envio = new Map(); // id → { enviando, erro }
export function limparEnvios() {
  envio.clear();
}
export const estadoEnvio = (id) => envio.get(String(id)) || { enviando: false, erro: '' };

async function recarregarOrq() {
  const area = estado.areaAtiva;
  const ger = estado.geracaoArea;
  try {
    const { dados } = await api.orqEstado(area);
    if (ger !== estado.geracaoArea || area !== estado.areaAtiva) return;
    estado.orqEstado = dados;
    emitir('orq-estado', dados);
  } catch {
    /* a próxima carga do Por ti traz */
  }
}

/** Chama o retomar; `aoMudar` redesenha. Devolve a resposta ou null. Ignora clique repetido. */
export async function continuarEmNovaConversa(id, aoMudar = () => {}) {
  const k = String(id);
  if (estadoEnvio(k).enviando) return null;
  envio.set(k, { enviando: true, erro: '' });
  aoMudar();
  try {
    const { dados } = await chamar(caminhoRetomar(id), { metodo: 'POST', corpo: corpoRetomar(), chave: novaChave() });
    envio.delete(k);
    const nova = dados && Number(dados.conversaId);
    avisar(Number.isInteger(nova) && nova > 0 ? `Pedido continua na conversa #${nova}.` : 'Pedido continua numa conversa nova.');
    aoMudar();
    // o Por ti aberto não redesenha sozinho com o estado novo: quem pediu redesenha quando ele chega
    recarregarOrq().then(() => aoMudar());
    return dados || {};
  } catch (e) {
    envio.set(k, { enviando: false, erro: mensagemRetomar(e) });
    aoMudar();
    return null;
  }
}

function paragrafo(cls, texto) {
  const p = h(`p.${cls}`);
  revelarEm(p, texto);
  return p;
}

/** A faixa de um item (ou null). `aoMudar` redesenha o Por ti. */
export function faixaCoordenacao(item, aoMudar) {
  const c = coordenacaoDe(item);
  if (!temFaixa(c)) return null;
  const titulo = tituloFaixa(c);
  const nota = notaRecuperada(c);
  const tom = mostraBotao(c) ? 'acao' : c.maeComErro ? 'calma' : 'ok';
  const partes = [];
  if (titulo) {
    partes.push(h('div.n3a-coord-cab',
      h('span.n3a-coord-ponto', { 'aria-hidden': 'true' }),
      h('strong.n3a-coord-tit', titulo)));
    for (const linha of detalhesFaixa(c)) partes.push(h('p.n3a-coord-txt', linha));
    if (c.motivoMae) partes.push(paragrafo('n3a-coord-txt', `Na coordenadora: ${c.motivoMae}`));
    if (c.motivoAcao) partes.push(paragrafo('n3a-coord-txt', `O que falta: ${c.motivoAcao}`));
  }
  if (nota) partes.push(h('p.n3a-coord-nota', nota));
  if (mostraBotao(c) && podeEscrever()) {
    const st = estadoEnvio(item.id);
    if (st.erro) partes.push(h('p.alerta.n3a-coord-erro', { role: 'alert' }, st.erro));
    partes.push(h('div.acoes.n3a-coord-acoes',
      botao(st.enviando ? 'Abrindo conversa nova…' : 'Continuar em nova conversa', {
        classe: 'primario pequeno',
        'data-acao': 'coord-nova-conversa',
        'data-item': String(item.id),
        disabled: st.enviando ? true : undefined,
        'aria-busy': st.enviando ? 'true' : undefined,
      }, () => continuarEmNovaConversa(item.id, aoMudar))));
  }
  return h('div.n3a-coord', { role: 'status', 'data-tom': tom, 'data-coord-item': String(item.id) }, partes);
}

function resolverSessaoCoordenacao(item) {
  if (!item || typeof item !== 'object') return '';
  if (typeof item.sessao === 'string' && item.sessao.trim()) return item.sessao.trim();
  const cid = item.conversa_id !== undefined && item.conversa_id !== null ? String(item.conversa_id).trim() : '';
  if (!cid || cid === '0') return '';
  for (const s of estado.sessoes.values()) {
    if (s && s.orq && String(s.orq.conversa_id ?? '') === cid && typeof s.sessao === 'string' && s.sessao.trim()) {
      return s.sessao.trim();
    }
  }
  const convs = estado.orqEstado && Array.isArray(estado.orqEstado.conversas) ? estado.orqEstado.conversas : [];
  const conv = convs.find((c) => c && String(c.id) === cid && typeof c.sessao === 'string' && c.sessao.trim());
  return conv ? conv.sessao.trim() : '';
}

/** Cartão do Por ti: o pedido e a faixa. */
export function cartaoCoordenacao(item, aoMudar) {
  const faixa = faixaCoordenacao(item, aoMudar);
  if (!faixa) return null;
  const pedido = h('p.n3a-coord-pedido');
  revelarEm(pedido, txt(item.texto, `Pedido #${item.id}`));
  const conv = item.conversa_id ? `Conversa #${item.conversa_id}${item.conversa_titulo ? ` · ${txt(item.conversa_titulo)}` : ''}` : '';
  const sessaoId = resolverSessaoCoordenacao(item);
  return h('li.porti-item', h('article.cartao.n3a-coord-cartao', { 'data-item-coord': String(item.id) },
    h('div.n3a-coord-topo',
      h('span.selo', `Pedido #${item.id}`),
      conv ? h('span.apoio', conv) : null,
      sessaoId ? h('div.perm-cab-acoes', botao('Abrir chat', { classe: 'fantasma pequeno', icone: 'conversas', 'data-abrir-sessao': sessaoId }, (e) => emitir('abrir-sessao', { sessao: sessaoId, origem: e.currentTarget }))) : null),
    pedido,
    faixa));
}

/** Seção para a sub-aba Tudo e Paradas do Por ti (ou null sem nada a mostrar). */
export function secaoCoordenacao(aoMudar) {
  const lista = itensComCoordenacao(estado.orqEstado).map((it) => cartaoCoordenacao(it, aoMudar)).filter(Boolean);
  if (!lista.length) return null;
  return h('section.n3a-porti-sec.n3a-coord-sec', { 'aria-label': 'Coordenação dos pedidos' }, h('ul.lista', lista));
}

/** Quantos pedidos pedem a pessoa (contador da sub-aba Tudo). */
export const contarPrecisaAcao = (orq) => itensComCoordenacao(orq).filter((it) => mostraBotao(coordenacaoDe(it))).length;
