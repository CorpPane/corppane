// Sub-vista lazy Conexões > Colab (CONTRATO.md §8).
// Regras invioláveis: 0 B na Faixa 1, zero atributos ou propriedades de estilo inline,
// construção exclusiva via createElement/textContent, texto externo via revelarEm() (M-73),
// 1ª conta vira padrão automático com alternância por disponibilidade e teto + auto-stop.

import { h, botao, limpar } from '../dom.js';
import { estado, ehSoApps } from '../estado.js';
import { chamar, novaChave, ErroApi, enc } from '../api.js';
import { abrirDialogo, confirmar, avisar } from '../dialogos.js';
import { revelarEm, segmentar } from '../revelar.js';
import { esqueleto } from '../vistas.js';
import { txt, tempoRelativo, FMT_NUMERO } from '../util.js';
import {
  carregarCssN4, quando, lista, obj, textoErro, blocoErroN4, vazioN4,
  seletor, dialogoForm, botaoDoisCliques, copiarTexto, contagem,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';

const ROTA = '/api/v1/conexoes/colab';
const HOSTS_OAUTH_GOOGLE = new Set(['accounts.google.com']);
const RE_SLUG = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const RE_EMAIL = /.+@.+\..+/;

export const ACELERADORES = Object.freeze(['CPU', 'T4', 'L4', 'G4', 'A100', 'H100', 'V5E1', 'V6E1']);
export const ACELERADORES_SEM_HIGH_MEM = Object.freeze(['L4', 'V5E1', 'V6E1']);
export const EVENTOS_SSE_COLAB = Object.freeze([
  'colab.conta.alterada',
  'colab.execucao.alterada',
  'colab.orfa.encerrada',
]);
export const ESTADOS_EXEC_ATIVOS = Object.freeze(['alocando', 'rodando', 'encerrando']);

const FMT_CU = new Intl.NumberFormat('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });

const ROTULO_ESTADO_CONTA = Object.freeze({
  ativa: 'Ativa',
  login_vencido: 'Login vencido',
  pausada: 'Pausada',
  erro: 'Erro',
  removendo: 'Removendo',
});

const TOM_ESTADO_CONTA = Object.freeze({
  ativa: 'ok',
  login_vencido: 'vez',
  pausada: '',
  erro: 'erro',
  removendo: 'marca',
});

const ROTULO_ESTADO_EXEC = Object.freeze({
  alocando: 'Alocando',
  rodando: 'Rodando',
  encerrando: 'Encerrando',
  concluida: 'Concluída',
  falhou: 'Falhou',
  timeout_total: 'Teto atingido',
  timeout_ocioso: 'Timeout ocioso',
  cancelada: 'Cancelada',
  login_vencido: 'Login vencido',
  orfa_encerrada: 'Órfã encerrada',
});

const TOM_ESTADO_EXEC = Object.freeze({
  alocando: 'marca',
  rodando: 'marca',
  encerrando: 'vez',
  concluida: 'ok',
  falhou: 'erro',
  timeout_total: 'vez',
  timeout_ocioso: 'vez',
  cancelada: '',
  login_vencido: 'vez',
  orfa_encerrada: 'vez',
});

const ROTULO_ORIGEM_EXEC = Object.freeze({
  mcp: 'MCP',
  codemode: 'Modo Código',
  rotina: 'Rotina',
  api_humana: 'Manual',
});

const MENSAGENS_COLAB = Object.freeze({
  'colab.sem_cota': 'Esta conta está sem Compute Units disponíveis.',
  'colab.limite_sessoes': 'Limite de sessões simultâneas desta conta atingido. Encerre uma sessão ativa antes de abrir outra.',
  'colab.acelerador_indisponivel': 'O acelerador escolhido não está disponível agora para esta conta.',
  'colab.login_vencido': 'A sessão Google desta conta venceu. Reautentique para voltar a usar.',
  'colab.conta_duplicada': 'Esta conta Google já está cadastrada sob outro perfil.',
  'colab.login_expirado': 'O prazo deste link de autorização venceu. Gere um novo link.',
  'colab.conta_explicita_obrigatoria': 'Selecione uma conta Colab ativa ou conecte uma nova conta.',
  'colab.segredo_bloqueado': 'Envio bloqueado pela política de segredos (.secrets/, .env ou chave privada).',
  'colab.conversa_contaminada': 'Operação bloqueada por proteção contra dados externos contaminados.',
  'auth.reauth_titular_obrigatoria': 'Esta operação exige confirmação de titular.',
  'auth.desafio_expirado': 'A confirmação de titular venceu. Tente novamente.',
});

export function carregarCssColab() {
  carregarCssN4();
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-colab')) return;
  const href = new URL('../../css/lazy/colab.css', import.meta.url).href;
  document.head.append(h('link', { id: 'css-lazy-colab', rel: 'stylesheet', href }));
}

export function podeVerColab() {
  return !ehSoApps() && (!estado.eu || estado.eu.tipo_ator === 'pessoa');
}

/** Valida que a URL de autorização OAuth é estritamente HTTPS no host oficial do Google, sem credenciais. */
export function urlAutorizacaoColabSegura(url) {
  try {
    const u = new URL(String(url || ''));
    if (u.protocol !== 'https:' || u.username || u.password) return null;
    if (!HOSTS_OAUTH_GOOGLE.has(u.hostname.toLowerCase())) return null;
    return u.href;
  } catch {
    return null;
  }
}

export function normalizarSlug(valor) {
  return txt(valor)
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^[-_]+|[-_]+$/g, '')
    .slice(0, 32);
}

export function validarPerfilColab({ apelido, perfil_slug, teto_padrao_min, timeout_ocioso_padrao_s }) {
  const ap = txt(apelido).trim();
  const sl = txt(perfil_slug).trim().toLowerCase();
  if (!ap || ap.length > 60) return 'Informe um apelido entre 1 e 60 caracteres.';
  if (RE_EMAIL.test(ap)) return 'Use um apelido descritivo, sem endereço de e-mail completo.';
  if (!RE_SLUG.test(sl)) return 'Use um slug de 1 a 32 caracteres (a-z, 0-9, hífen ou sublinhado).';
  const teto = Number(teto_padrao_min);
  if (!Number.isInteger(teto) || teto < 1 || teto > 1440) return 'Teto padrão deve ficar entre 1 e 1440 minutos.';
  const ocioso = Number(timeout_ocioso_padrao_s);
  if (!Number.isInteger(ocioso) || ocioso < 10 || ocioso > 3600) return 'Timeout ocioso deve ficar entre 10 e 3600 segundos.';
  return null;
}

export function textoSeguro(valor, fallback = '', tag = 'span', classe = '') {
  const el = h(classe ? `${tag}.${classe}` : tag);
  const n = revelarEm(el, txt(valor, fallback));
  if (n > 0) {
    el.classList.add('n4t-oculto');
    el.setAttribute('title', `${n} caractere(s) oculto(s) revelado(s) como U+XXXX`);
  }
  return el;
}

export function revelarTextoPlano(valor, fallback = '') {
  const { segs } = segmentar(txt(valor, fallback));
  return segs.map((s) => (s.t !== undefined ? s.t : `[${s.u}]`)).join('');
}

export function preSaidaSegura(texto, rotulo = 'Saída redigida da execução') {
  const pre = h('pre.clb-pre', { tabindex: '0', 'aria-label': rotulo });
  const n = revelarEm(pre, txt(texto));
  return n > 0
    ? h('div.clb-detalhe-corpo',
      h('p.alerta.n4t-aviso-oculto', { role: 'note' }, `Atenção: ${n} caractere(s) oculto(s) revelado(s) como U+XXXX.`),
      pre)
    : pre;
}

export function textoErroColab(e) {
  if (e instanceof ErroApi && e.codigo && MENSAGENS_COLAB[e.codigo]) {
    const base = MENSAGENS_COLAB[e.codigo];
    const espera = e.status === 429 && e.esperarS ? ` Aguarde ${e.esperarS} s.` : '';
    return `${base}${espera} (${e.codigo})`;
  }
  return textoErro(e);
}

function paraMs(v) {
  if (v === null || v === undefined || v === '') return NaN;
  if (typeof v === 'number') return v < 1e12 ? v * 1000 : v;
  return Date.parse(v);
}

export function formatarDuracao(inicio, fim, agora = Date.now()) {
  const i = paraMs(inicio);
  if (!Number.isFinite(i)) return '-';
  const f = fim !== null && fim !== undefined && fim !== '' ? paraMs(fim) : agora;
  if (!Number.isFinite(f)) return '-';
  const s = Math.max(0, Math.round((f - i) / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  const rs = s % 60;
  if (m < 60) return rs ? `${m} min ${rs} s` : `${m} min`;
  const hh = Math.floor(m / 60);
  const rm = m % 60;
  return rm ? `${hh} h ${rm} min` : `${hh} h`;
}

export function formatarCUs(saldo, taxa) {
  const s = saldo !== null && saldo !== undefined && saldo !== '' ? Number(saldo) : NaN;
  const t = taxa !== null && taxa !== undefined && taxa !== '' ? Number(taxa) : NaN;
  if (!Number.isFinite(s) && !Number.isFinite(t)) return 'Não medido';
  const partes = [];
  if (Number.isFinite(s)) partes.push(`${FMT_CU.format(s)} CUs`);
  if (Number.isFinite(t)) partes.push(`${FMT_CU.format(t)} CU/h`);
  return partes.join(' · ');
}

function seloConta(est) {
  const k = txt(est, 'ativa');
  const tom = TOM_ESTADO_CONTA[k] || '';
  return h(`span.selo${tom ? '.' + tom : ''}`, { 'data-estado-item': k }, ROTULO_ESTADO_CONTA[k] || k.replace(/_/g, ' '));
}

function seloExecucao(est) {
  const k = txt(est);
  const tom = TOM_ESTADO_EXEC[k] || '';
  return h(`span.selo${tom ? '.' + tom : ''}`, { 'data-estado-item': k }, ROTULO_ESTADO_EXEC[k] || k.replace(/_/g, ' ') || 'Desconhecido');
}

function nomeArea(areaId) {
  const id = txt(areaId);
  if (!id) return 'Qualquer área (seleção explícita)';
  if (id === '*') return 'Global (todas as áreas)';
  const a = lista(estado.areas).find((x) => x && x.id === id);
  return a && a.nome ? `${a.nome} (${id})` : id;
}

function opcoesAreas(incluirGlobal = false) {
  const base = [];
  if (incluirGlobal) base.push(['*', 'Global (todas as áreas)']);
  else base.push(['', 'Qualquer área (seleção explícita)']);
  const vistas = new Set();
  for (const a of lista(estado.areas)) {
    if (!a || !a.id || a.arquivada || vistas.has(a.id)) continue;
    vistas.add(a.id);
    base.push([a.id, `${revelarTextoPlano(a.nome, a.id)} (${revelarTextoPlano(a.id)})`]);
  }
  const ativa = txt(estado.areaAtiva);
  if (ativa && !vistas.has(ativa)) base.push([ativa, revelarTextoPlano(ativa)]);
  return base;
}

async function extrairDesafioId(pedirDesafio, acaoCodigo, alvo) {
  const res = await pedirDesafio('titular_reauth', { acao_codigo: acaoCodigo, alvo });
  if (!res) return null;
  return typeof res === 'string' ? res : txt(res.desafio_id) || null;
}

/** Cliente HTTP fechado das 13 rotas de `/api/v1/conexoes/colab/*` (CONTRATO.md §8.2). */
export function criarApiColab({ chamarImpl = chamar } = {}) {
  const get = (c, sinal) => chamarImpl(c, { sinal });
  const mut = (metodo, c, corpo, chave) => chamarImpl(c, { metodo, corpo, chave: chave || novaChave() });
  return {
    estado: (sinal) => get(ROTA, sinal),
    iniciarLogin: (corpo, chave) => mut('POST', `${ROTA}/contas/iniciar-login`, corpo, chave),
    enviarCodigo: (loginId, codigo, chave) => mut('POST', `${ROTA}/logins/${enc(loginId)}/codigo`, { codigo }, chave),
    reautenticar: (id, desafio_id, chave) => mut('POST', `${ROTA}/contas/${enc(id)}/reautenticar`, { desafio_id }, chave),
    atualizarConta: (id, corpo, chave) => mut('PATCH', `${ROTA}/contas/${enc(id)}`, corpo, chave),
    removerConta: (id, corpo, chave) => mut('DELETE', `${ROTA}/contas/${enc(id)}`, corpo, chave),
    definirPadrao: (area_id, conta_id, chave) => mut('PUT', `${ROTA}/padrao`, { area_id, conta_id }, chave),
    removerPadrao: (area_id) => chamarImpl(`${ROTA}/padrao?area_id=${enc(area_id)}`, { metodo: 'DELETE' }),
    conferirConta: (id, chave) => mut('POST', `${ROTA}/contas/${enc(id)}/conferir`, {}, chave),
    encerrarSessao: (contaId, endpoint, chave) => mut('POST', `${ROTA}/contas/${enc(contaId)}/sessoes/encerrar`, { endpoint }, chave),
    executar: (corpo, chave) => mut('POST', `${ROTA}/execucoes`, corpo, chave),
    detalheExecucao: (id, sinal) => get(`${ROTA}/execucoes/${enc(id)}`, sinal),
    cancelarExecucao: (id, chave) => mut('POST', `${ROTA}/execucoes/${enc(id)}/cancelar`, {}, chave),
  };
}

/** Monta a sub-vista completa Conexões > Colab. */
export function montarPainelColab(el, deps = {}) {
  if (!podeVerColab()) {
    limpar(el, h('div.faixa.erro', { role: 'alert', 'data-estado': 'erro', 'data-status': '403' },
      'Aba Colab disponível apenas para conta humana com acesso completo (403).'));
    return { recarregar: async () => {}, aplicarEventoSse: () => {}, destruir: () => {}, obterEstado: () => null };
  }

  carregarCssColab();
  const apiColab = deps.api || criarApiColab({ chamarImpl: deps.chamarImpl });
  const pedirDesafio = deps.obterDesafio || obterDesafio;
  const aoContador = typeof deps.aoContador === 'function' ? deps.aoContador : () => {};

  const st = {
    situacao: 'inicial', // inicial | carregando | ok | erro
    erro: null,
    disponivel_no_servidor: true,
    cli_versao: '',
    politica: { todas_gpus_liberadas: true, rodizio_automatico: true },
    contas: [],
    padroes_area: [],
    sessoes_ativas: [],
    execucoes_recentes: [],
  };

  let ctl = null;
  let geracao = 0;
  let destruido = false;
  const conferindo = new Set();
  const cancelando = new Set();
  const abertosSaida = new Set();
  const carregandoSaida = new Set();
  const errosSaida = new Map();

  const wrap = h('div.clb-wrap', { 'data-vista-colab': '1' });
  limpar(el, wrap);

  function notificarContador() {
    const vencidas = st.contas.filter((c) => c && c.estado === 'login_vencido').length;
    aoContador(vencidas);
  }

  function contaPorId(id) {
    return st.contas.find((c) => c && txt(c.id) === txt(id)) || null;
  }

  function padroesDaConta(contaId) {
    return st.padroes_area.filter((p) => p && txt(p.conta_id) === txt(contaId));
  }

  function aplicarPayload(dados) {
    const d = obj(dados);
    st.disponivel_no_servidor = d.disponivel_no_servidor !== false;
    st.cli_versao = txt(d.cli_versao);
    const pol = obj(d.politica);
    st.politica = {
      todas_gpus_liberadas: pol.todas_gpus_liberadas !== false,
      rodizio_automatico: pol.rodizio_automatico === true,
    };
    st.contas = lista(d.contas);
    st.padroes_area = lista(d.padroes_area);
    st.sessoes_ativas = lista(d.sessoes_ativas);
    st.execucoes_recentes = lista(d.execucoes_recentes).slice(0, 30);
    notificarContador();
  }

  function mesclarConta(conta) {
    if (!conta || !conta.id) return;
    const i = st.contas.findIndex((c) => c && txt(c.id) === txt(conta.id));
    if (i >= 0) st.contas[i] = { ...st.contas[i], ...conta };
    else st.contas.unshift(conta);
    notificarContador();
  }

  function mesclarExecucao(exec) {
    if (!exec || !exec.id) return;
    const i = st.execucoes_recentes.findIndex((x) => x && txt(x.id) === txt(exec.id));
    if (i >= 0) st.execucoes_recentes[i] = { ...st.execucoes_recentes[i], ...exec };
    else st.execucoes_recentes = [exec, ...st.execucoes_recentes].slice(0, 30);
  }

  async function carregar(forcar = false) {
    if (destruido) return;
    if (!forcar && st.situacao === 'carregando') return;
    if (ctl) ctl.abort();
    const localCtl = typeof AbortController === 'function' ? new AbortController() : null;
    ctl = localCtl;
    const ger = ++geracao;
    if (st.situacao !== 'ok') {
      st.situacao = 'carregando';
      desenhar();
    }
    try {
      const { dados } = await apiColab.estado(localCtl ? localCtl.signal : undefined);
      if (destruido || ger !== geracao) return;
      aplicarPayload(dados);
      st.erro = null;
      st.situacao = 'ok';
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (destruido || ger !== geracao) return;
      st.erro = e;
      st.situacao = 'erro';
    } finally {
      if (ctl === localCtl) ctl = null;
    }
    if (!destruido) desenhar();
  }

  function aplicarEventoSse(nome, dados) {
    if (destruido || !EVENTOS_SSE_COLAB.includes(nome)) return;
    const d = obj(dados);
    if (nome === 'colab.conta.alterada') {
      const id = txt(d.conta_id);
      if (!id) return;
      if (txt(d.estado) === 'removendo') {
        st.contas = st.contas.filter((c) => c && txt(c.id) !== id);
        st.padroes_area = st.padroes_area.filter((p) => p && txt(p.conta_id) !== id);
        st.sessoes_ativas = st.sessoes_ativas.filter((s) => s && txt(s.conta_id) !== id);
        if (st.situacao === 'ok') desenhar();
        return;
      }
      const atual = contaPorId(id);
      if (atual) {
        const patch = { id };
        if (d.perfil_slug !== undefined) patch.perfil_slug = d.perfil_slug;
        if (d.estado !== undefined) patch.estado = d.estado;
        if (d.motivo_estado !== undefined) patch.motivo_estado = d.motivo_estado;
        if (d.cu_saldo !== undefined) patch.cu_saldo = d.cu_saldo;
        if (d.cu_taxa_hora !== undefined) patch.cu_taxa_hora = d.cu_taxa_hora;
        if (d.cu_medido_em !== undefined) patch.cu_medido_em = d.cu_medido_em;
        mesclarConta(patch);
        if (st.situacao === 'ok') desenhar();
      } else {
        carregar(true);
      }
      return;
    }
    if (nome === 'colab.execucao.alterada') {
      const id = txt(d.execucao_id);
      if (!id) return;
      const existente = st.execucoes_recentes.find((x) => x && txt(x.id) === id);
      if (existente) {
        mesclarExecucao({
          id,
          conta_id: d.conta_id || existente.conta_id,
          acelerador: d.acelerador || existente.acelerador,
          estado: d.estado || existente.estado,
          codigo_saida: d.codigo_saida !== undefined ? d.codigo_saida : existente.codigo_saida,
          encerrada_em: d.encerrada_em !== undefined ? d.encerrada_em : existente.encerrada_em,
        });
        if (!ESTADOS_EXEC_ATIVOS.includes(txt(d.estado))) {
          st.sessoes_ativas = st.sessoes_ativas.filter((s) => txt(s.execucao_id) !== id);
        }
        if (st.situacao === 'ok') desenhar();
      } else {
        mesclarExecucao({
          id,
          conta_id: txt(d.conta_id),
          acelerador: txt(d.acelerador, 'CPU'),
          estado: txt(d.estado, 'alocando'),
          codigo_saida: d.codigo_saida ?? null,
          iniciada_em: Date.now(),
          encerrada_em: d.encerrada_em ?? null,
        });
        if (st.situacao === 'ok') desenhar();
      }
      return;
    }
    if (nome === 'colab.orfa.encerrada') {
      const ep = txt(d.endpoint);
      const exId = txt(d.execucao_id);
      if (ep) {
        st.sessoes_ativas = st.sessoes_ativas.filter((s) => txt(s.endpoint || s.endpoint_remoto) !== ep);
      }
      if (exId) {
        const ex = st.execucoes_recentes.find((x) => x && txt(x.id) === exId);
        if (ex) mesclarExecucao({ id: exId, estado: 'orfa_encerrada', encerrada_em: Date.now() });
      }
      avisar('Sessão órfã do Colab encerrada automaticamente pelo reconciliador.');
      if (st.situacao === 'ok') desenhar();
    }
  }

  // ---------- Fluxo modal 2 passos (LinkCodigoColado) ----------

  function abrirModalConectar({ contaReauth = null, loginInicial = null } = {}) {
    let passo = loginInicial ? 2 : 1;
    let loginAtual = loginInicial ? obj(loginInicial) : null;
    let tentativas = 0;
    let slugEditado = false;
    let ocupado = false;
    let inpCodigoAtual = null;

    const corpo = h('div.form-grade');
    const rodape = h('div.dlg-rodape');
    const erroEl = h('div.alerta', { role: 'alert', hidden: true });

    const mostrarErro = (msg) => {
      erroEl.hidden = !msg;
      erroEl.textContent = msg || '';
    };

    const inpApelido = h('input.campo', {
      type: 'text', maxlength: '60', autocomplete: 'off', placeholder: 'Ex.: Colab Principal',
      'aria-label': 'Apelido da conta', 'data-campo': 'colab-apelido',
    });
    const inpSlug = h('input.campo.mono', {
      type: 'text', maxlength: '32', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'none',
      placeholder: 'Ex.: principal', 'aria-label': 'Slug do perfil', 'data-campo': 'colab-slug',
    });
    inpApelido.addEventListener('input', () => {
      if (!slugEditado) inpSlug.value = normalizarSlug(inpApelido.value);
    });
    inpSlug.addEventListener('input', () => { slugEditado = inpSlug.value.trim().length > 0; });

    const selArea = seletor('Área vinculada (opcional)', opcoesAreas(false), '', { 'data-campo': 'colab-area' });
    const inpTeto = h('input.campo.num', {
      type: 'number', min: '1', max: '1440', value: '30',
      'aria-label': 'Teto padrão em minutos', 'data-campo': 'colab-teto-min',
    });
    const inpOcioso = h('input.campo.num', {
      type: 'number', min: '10', max: '3600', value: '120',
      'aria-label': 'Timeout ocioso padrão em segundos', 'data-campo': 'colab-ocioso-s',
    });

    let dlg;

    function barraPassos() {
      return h('ol.clb-passos', { 'aria-label': 'Etapas da conexão' },
        h('li.clb-passo', {
          'data-atual': passo === 1 ? '1' : undefined,
          'data-feito': passo === 2 ? '1' : undefined,
        }, contaReauth ? '1. Titular confirmado' : '1. Perfil e limites'),
        h('li.clb-passo', {
          'data-atual': passo === 2 ? '1' : undefined,
        }, '2. Autorização Google'));
    }

    async function avancarPasso1() {
      if (ocupado) return;
      mostrarErro('');
      const payload = {
        apelido: inpApelido.value.trim(),
        perfil_slug: inpSlug.value.trim().toLowerCase(),
        teto_padrao_min: Number(inpTeto.value),
        timeout_ocioso_padrao_s: Number(inpOcioso.value),
      };
      if (selArea.value) payload.area_id = selArea.value;
      const errVal = validarPerfilColab(payload);
      if (errVal) { mostrarErro(errVal); return; }

      ocupado = true;
      renderModal();
      try {
        const { dados } = await apiColab.iniciarLogin(payload);
        loginAtual = obj(dados);
        tentativas = 0;
        passo = 2;
      } catch (e) {
        mostrarErro(textoErroColab(e));
      } finally {
        ocupado = false;
        renderModal();
      }
    }

    async function enviarCodigoPasso2() {
      if (ocupado || !loginAtual || !inpCodigoAtual) return;
      mostrarErro('');
      const cod = inpCodigoAtual.value.trim();
      inpCodigoAtual.value = '';
      if (!cod || /[\r\n]/.test(cod)) {
        mostrarErro('Cole o código de autorização do Google em uma única linha.');
        return;
      }
      ocupado = true;
      tentativas += 1;
      renderModal();
      try {
        const { dados } = await apiColab.enviarCodigo(txt(loginAtual.login_id), cod);
        if (dados && dados.conta) mesclarConta(dados.conta);
        dlg.close('ok');
        avisar(contaReauth ? 'Conta Google Colab reautenticada.' : 'Conta Google Colab conectada.');
        await carregar(true);
      } catch (e) {
        mostrarErro(textoErroColab(e));
        ocupado = false;
        renderModal();
      }
    }

    function renderModal() {
      if (passo === 1) {
        inpCodigoAtual = null;
        limpar(corpo,
          barraPassos(),
          h('p.apoio', 'Conta estritamente pessoal do titular, cifrada no Cofre v2. A próxima etapa pede confirmação de titular antes de gerar o link oficial do Google.'),
          h('label.rotulo', 'Apelido', inpApelido),
          h('label.rotulo', 'Slug do perfil', inpSlug, h('span.ajuda', 'Identificador explícito usado por agentes e rotinas (ex.: principal, video).')),
          h('label.rotulo', 'Área vinculada (opcional)', selArea),
          h('div.clb-grade-2',
            h('label.rotulo', 'Teto padrão (min)', inpTeto),
            h('label.rotulo', 'Timeout ocioso (s)', inpOcioso)),
          erroEl);
        limpar(rodape,
          botao('Cancelar', { 'data-acao': 'dialogo-cancelar', disabled: ocupado ? true : undefined }, () => dlg.close()),
          botao(ocupado ? 'Confirmando…' : 'Gerar link do Google', {
            classe: 'primario', 'data-acao': 'colab-iniciar-login', disabled: ocupado ? true : undefined,
          }, avancarPasso1));
        return;
      }

      const l = obj(loginAtual);
      const urlSegura = urlAutorizacaoColabSegura(l.auth_url);
      const inpCod = h('input.campo.mono', {
        type: 'text', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'none', maxlength: '2048',
        placeholder: 'Cole aqui o código exibido pelo Google',
        'aria-label': 'Código de autorização do Google', 'data-campo': 'colab-codigo',
      });
      inpCodigoAtual = inpCod;
      let erroExpirado = false;
      const expirado = l.expira_em && paraMs(l.expira_em) <= Date.now();
      const btnConcluir = botao(ocupado ? 'Validando…' : 'Concluir conexão', {
        classe: 'primario', 'data-acao': 'colab-enviar-codigo',
        disabled: ocupado || !urlSegura || expirado || erroExpirado ? true : undefined,
      }, enviarCodigoPasso2);

      limpar(corpo,
        barraPassos(),
        l.expira_em ? h('p.apoio', 'Link válido por ', contagem(l.expira_em, () => {
          erroExpirado = true;
          btnConcluir.disabled = true;
          mostrarErro('O link de autorização venceu. Gere um novo link.');
        }), '.') : null,
        urlSegura
          ? h('div.clb-link-box',
            h('p.apoio', '1. Abra o link oficial abaixo, entre com a conta Google desejada e copie o código exibido ao final.'),
            h('div.acoes',
              h('a.botao.primario', {
                href: urlSegura, target: '_blank', rel: 'noopener noreferrer', referrerpolicy: 'no-referrer',
                'data-acao': 'colab-abrir-google',
              }, 'Abrir autorização do Google'),
              botao('Copiar link', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'colab-copiar-link' }, () => copiarTexto(urlSegura, avisar))),
            l.redirect_uri ? h('p.clb-link-url', 'Retorno esperado: ', textoSeguro(l.redirect_uri)) : null)
          : h('div.alerta', { role: 'alert' }, 'O link de autorização retornado pelo servidor não passou na validação de origem segura.'),
        h('label.rotulo',
          `2. Cole o código de autorização (tentativa ${Math.min(tentativas + 1, 3)} de 3)`,
          inpCod),
        erroEl);

      limpar(rodape,
        !contaReauth
          ? botao('Voltar', { classe: 'fantasma', 'data-acao': 'colab-voltar-passo1', disabled: ocupado ? true : undefined }, () => {
            passo = 1;
            mostrarErro('');
            renderModal();
          })
          : botao('Novo link', { classe: 'fantasma', 'data-acao': 'colab-novo-link-reauth', disabled: ocupado ? true : undefined }, () => {
            dlg.close();
            acionarReautenticar(contaReauth);
          }),
        botao('Cancelar', { 'data-acao': 'dialogo-cancelar', disabled: ocupado ? true : undefined }, () => dlg.close()),
        btnConcluir);
    }

    dlg = abrirDialogo({
      titulo: contaReauth ? `Reautenticar ${revelarTextoPlano(contaReauth.apelido, contaReauth.perfil_slug)}` : 'Conectar conta Google Colab',
      classe: 'n4t-dlg.clb-dlg',
      corpo: [corpo, rodape],
      aoFechar: () => {
        if (inpCodigoAtual) inpCodigoAtual.value = '';
      },
    });
    renderModal();
  }

  // ---------- Ações de conta ----------

  async function acionarConferir(conta) {
    const id = txt(conta.id);
    if (conferindo.has(id)) return;
    conferindo.add(id);
    desenhar();
    try {
      const { dados } = await apiColab.conferirConta(id);
      if (dados && dados.conta) mesclarConta(dados.conta);
      if (dados && Array.isArray(dados.sessoes_remotas)) {
        const outras = st.sessoes_ativas.filter((s) => txt(s.conta_id) !== id);
        st.sessoes_ativas = [...outras, ...dados.sessoes_remotas.map((s) => ({ conta_id: id, ...s }))];
      }
      const estadoNovo = dados && dados.conta ? txt(dados.conta.estado) : txt(conta.estado);
      avisar(estadoNovo === 'login_vencido'
        ? 'Sessão vencida detectada. Reautentique esta conta para voltar a usar.'
        : 'Conta conferida com sucesso.', estadoNovo === 'login_vencido');
    } catch (e) {
      avisar(textoErroColab(e), true);
    } finally {
      conferindo.delete(id);
      if (!destruido) desenhar();
    }
  }

  function abrirModalPadrao(conta) {
    const atuais = padroesDaConta(conta.id);
    const areaInicial = txt(estado.areaAtiva, '*');
    const selAlvo = seletor('Área de destino', opcoesAreas(true), areaInicial, { 'data-campo': 'colab-padrao-area' });

    const listaAtuais = h('div.clb-padrao-lista');
    const pintarAtuais = () => {
      const regs = padroesDaConta(conta.id);
      limpar(listaAtuais, regs.length
        ? regs.map((p) => h('div.clb-padrao-item',
          h('span', textoSeguro(nomeArea(p.area_id))),
          botao('Remover padrão', { classe: 'pequeno fantasma', 'data-acao': 'colab-remover-padrao', 'data-area-padrao': txt(p.area_id) }, async () => {
            try {
              await apiColab.removerPadrao(txt(p.area_id));
              st.padroes_area = st.padroes_area.filter((x) => !(txt(x.area_id) === txt(p.area_id) && txt(x.conta_id) === txt(conta.id)));
              avisar('Padrão explícito removido.');
              pintarAtuais();
              desenhar();
            } catch (e) {
              avisar(textoErroColab(e), true);
            }
          })))
        : h('p.apoio', 'Esta conta ainda não é padrão de nenhuma área.'));
    };
    pintarAtuais();

    dialogoForm({
      titulo: `Padrão explícito: ${revelarTextoPlano(conta.apelido, conta.perfil_slug)}`,
      rotuloOk: 'Definir padrão',
      classe: 'clb-dlg',
      corpo: [
        h('p.apoio', 'Define qual conta tem prioridade quando uma chamada na área não informar o slug. Se ela estiver indisponível ou sem vaga, outra conta ativa assume automaticamente.'),
        h('label.rotulo', 'Definir como padrão de', selAlvo),
        atuais.length ? h('div.form-grade', h('h3', 'Padrões atuais desta conta'), listaAtuais) : listaAtuais,
      ],
      enviar: async () => {
        const areaId = txt(selAlvo.value, '*');
        const { dados } = await apiColab.definirPadrao(areaId, txt(conta.id));
        const novo = obj(dados && dados.padrao ? dados.padrao : { area_id: areaId, conta_id: txt(conta.id), definido_em: Date.now() });
        st.padroes_area = [...st.padroes_area.filter((p) => txt(p.area_id) !== areaId), novo];
        avisar(`Padrão definido para ${nomeArea(areaId)}.`);
        desenhar();
        return true;
      },
    });
  }

  function abrirModalEditar(conta) {
    const inpAp = h('input.campo', { type: 'text', maxlength: '60', value: txt(conta.apelido), 'aria-label': 'Apelido', 'data-campo': 'colab-edit-apelido' });
    const selAr = seletor('Área vinculada', opcoesAreas(false), txt(conta.area_id), { 'data-campo': 'colab-edit-area' });
    const inpTeto = h('input.campo.num', { type: 'number', min: '1', max: '1440', value: String(Number(conta.teto_padrao_min) || 30), 'aria-label': 'Teto padrão (min)', 'data-campo': 'colab-edit-teto' });
    const inpOcioso = h('input.campo.num', { type: 'number', min: '10', max: '3600', value: String(Number(conta.timeout_ocioso_padrao_s) || 120), 'aria-label': 'Timeout ocioso (s)', 'data-campo': 'colab-edit-ocioso' });
    const inpMax = h('input.campo.num', { type: 'number', min: '1', max: '5', value: String(Number(conta.max_sessoes_simultaneas) || 2), 'aria-label': 'Máximo de sessões simultâneas', 'data-campo': 'colab-edit-max-sessoes' });
    const chkPub = h('input', { type: 'checkbox', checked: !!conta.usar_public_api, 'data-campo': 'colab-edit-public-api' });

    dialogoForm({
      titulo: `Editar tetos: ${revelarTextoPlano(conta.apelido, conta.perfil_slug)}`,
      rotuloOk: 'Salvar alterações',
      classe: 'clb-dlg',
      corpo: [
        h('label.rotulo', 'Apelido', inpAp),
        h('label.rotulo', 'Área vinculada', selAr),
        h('div.clb-grade-2',
          h('label.rotulo', 'Teto total padrão (min)', inpTeto),
          h('label.rotulo', 'Timeout ocioso padrão (s)', inpOcioso)),
        h('label.rotulo', 'Máximo de sessões simultâneas (1 a 5)', inpMax),
        h('label.n4t-check', chkPub, h('span', 'Usar Public API do Colab nesta conta')),
      ],
      enviar: async () => {
        const apelido = inpAp.value.trim();
        const teto = Number(inpTeto.value);
        const ocioso = Number(inpOcioso.value);
        const maxSes = Number(inpMax.value);
        const err = validarPerfilColab({ apelido, perfil_slug: txt(conta.perfil_slug, 'ok'), teto_padrao_min: teto, timeout_ocioso_padrao_s: ocioso });
        if (err) throw err;
        if (!Number.isInteger(maxSes) || maxSes < 1 || maxSes > 5) throw 'Máximo de sessões simultâneas deve ficar entre 1 e 5.';
        try {
          const { dados } = await apiColab.atualizarConta(txt(conta.id), {
            apelido,
            area_id: selAr.value || null,
            teto_padrao_min: teto,
            timeout_ocioso_padrao_s: ocioso,
            max_sessoes_simultaneas: maxSes,
            usar_public_api: chkPub.checked,
            etag_base: txt(conta.etag),
          });
          if (dados && dados.conta) mesclarConta(dados.conta);
          avisar('Limites atualizados.');
          desenhar();
          return true;
        } catch (e) {
          if (e instanceof ErroApi && e.status === 409) carregar(true);
          throw textoErroColab(e);
        }
      },
    });
  }

  async function acionarReautenticar(conta) {
    try {
      const desafioId = await extrairDesafioId(pedirDesafio, 'colab.conta.reautenticar', { conta_id: txt(conta.id) });
      if (!desafioId) return;
      const { dados } = await apiColab.reautenticar(txt(conta.id), desafioId);
      abrirModalConectar({ contaReauth: conta, loginInicial: dados });
    } catch (e) {
      avisar(textoErroColab(e), true);
    }
  }

  async function acionarPausar(conta) {
    const proximo = conta.estado !== 'pausada';
    try {
      const { dados } = await apiColab.atualizarConta(txt(conta.id), { pausada: proximo, etag_base: txt(conta.etag) });
      if (dados && dados.conta) mesclarConta(dados.conta);
      else mesclarConta({ id: conta.id, estado: proximo ? 'pausada' : 'ativa' });
      avisar(proximo ? 'Conta pausada.' : 'Conta retomada.');
      desenhar();
    } catch (e) {
      avisar(textoErroColab(e), true);
      if (e instanceof ErroApi && e.status === 409) carregar(true);
    }
  }

  async function acionarRemover(conta) {
    const nome = revelarTextoPlano(conta.apelido, conta.perfil_slug);
    const ok = await confirmar({
      titulo: `Remover conta ${nome}`,
      texto: 'Sessões gerenciadas pelo CorpPane nesta conta serão encerradas e a credencial OAuth será apagada do Cofre v2. Exige confirmação de titular.',
      rotuloOk: 'Continuar e confirmar titular',
      perigo: true,
    });
    if (!ok) return;
    try {
      const desafioId = await extrairDesafioId(pedirDesafio, 'colab.conta.remover', { conta_id: txt(conta.id) });
      if (!desafioId) return;
      const { dados } = await apiColab.removerConta(txt(conta.id), { desafio_id: desafioId, etag_base: txt(conta.etag) });
      const encQtd = Number(dados && dados.sessoes_encerradas) || 0;
      st.contas = st.contas.filter((c) => txt(c.id) !== txt(conta.id));
      st.padroes_area = st.padroes_area.filter((p) => txt(p.conta_id) !== txt(conta.id));
      st.sessoes_ativas = st.sessoes_ativas.filter((s) => txt(s.conta_id) !== txt(conta.id));
      notificarContador();
      avisar(encQtd > 0 ? `Conta removida (${encQtd} sessão(ões) encerrada(s)).` : 'Conta removida.');
      if (st.contas.length > 0) await carregar(true);
      else desenhar();
    } catch (e) {
      avisar(textoErroColab(e), true);
      if (e instanceof ErroApi && e.status === 409) carregar(true);
    }
  }

  // ---------- Ações de sessões e execuções ----------

  async function acionarEncerrarSessao(sessao) {
    const contaId = txt(sessao.conta_id);
    const endpoint = txt(sessao.endpoint || sessao.endpoint_remoto);
    if (!contaId || !endpoint) return;
    try {
      await apiColab.encerrarSessao(contaId, endpoint);
      st.sessoes_ativas = st.sessoes_ativas.filter((s) => !(txt(s.conta_id) === contaId && txt(s.endpoint || s.endpoint_remoto) === endpoint));
      avisar('Sessão encerrada no Colab.');
      desenhar();
    } catch (e) {
      avisar(textoErroColab(e), true);
    }
  }

  async function acionarCancelarExecucao(exec) {
    const id = txt(exec.id);
    if (!id || cancelando.has(id)) return;
    cancelando.add(id);
    desenhar();
    try {
      const { dados } = await apiColab.cancelarExecucao(id);
      if (dados && dados.execucao) mesclarExecucao(dados.execucao);
      else mesclarExecucao({ id, estado: 'cancelada', encerrada_em: Date.now() });
      st.sessoes_ativas = st.sessoes_ativas.filter((s) => txt(s.execucao_id) !== id);
      avisar('Execução cancelada (SIGINT + auto-stop enviados).');
    } catch (e) {
      avisar(textoErroColab(e), true);
    } finally {
      cancelando.delete(id);
      if (!destruido) desenhar();
    }
  }

  async function carregarSaidaExecucao(exec) {
    const id = txt(exec.id);
    if (!id || carregandoSaida.has(id)) return;
    carregandoSaida.add(id);
    errosSaida.delete(id);
    desenhar();
    try {
      const { dados } = await apiColab.detalheExecucao(id);
      if (dados && dados.execucao) mesclarExecucao({ ...dados.execucao, _saida_carregada: true });
    } catch (e) {
      errosSaida.set(id, textoErroColab(e));
    } finally {
      carregandoSaida.delete(id);
      if (!destruido) desenhar();
    }
  }

  function abrirModalExecutar() {
    const ativas = st.contas.filter((c) => c && c.estado === 'ativa');
    if (!ativas.length) {
      avisar('Conecte ou reative uma conta Colab ativa antes de executar.', true);
      return;
    }
    const autoAtivo = st.politica.rodizio_automatico !== false;
    const opcoesConta = [
      ...(autoAtivo ? [['', 'Automática (alternar por disponibilidade)']] : []),
      ...ativas.map((c) => [txt(c.id), `${revelarTextoPlano(c.apelido, c.perfil_slug)} (${revelarTextoPlano(c.perfil_slug)})`]),
    ];
    const selConta = seletor(
      autoAtivo ? 'Conta Colab' : 'Conta Colab (seleção explícita)',
      opcoesConta,
      autoAtivo ? '' : txt(ativas[0].id),
      { 'data-campo': 'colab-exec-conta' },
    );
    const selAcc = seletor(
      'Acelerador (GPU / TPU)',
      ACELERADORES.map((a) => [a, a]),
      'T4',
      { 'data-campo': 'colab-exec-acc' },
    );
    const chkHigh = h('input', { type: 'checkbox', 'data-campo': 'colab-exec-high-mem' });
    const ajudaHigh = h('span.ajuda', 'Disponível para CPU, T4, G4, A100 e H100.');
    const sincronizarHigh = () => {
      const semHigh = ACELERADORES_SEM_HIGH_MEM.includes(selAcc.value);
      chkHigh.disabled = semHigh;
      if (semHigh) chkHigh.checked = false;
      ajudaHigh.textContent = semHigh
        ? `O acelerador ${selAcc.value} ignora a opção High-RAM no Colab.`
        : 'Disponível para CPU, T4, G4, A100 e H100.';
    };
    selAcc.addEventListener('change', sincronizarHigh);
    sincronizarHigh();

    const inpTeto = h('input.campo.num', { type: 'number', min: '15', max: '86400', value: '600', 'aria-label': 'Teto total em segundos', 'data-campo': 'colab-exec-teto' });
    const inpOcioso = h('input.campo.num', { type: 'number', min: '10', max: '3600', value: '120', 'aria-label': 'Timeout ocioso em segundos', 'data-campo': 'colab-exec-ocioso' });
    const inpCodigo = h('textarea.campo.clb-textarea', {
      placeholder: 'import torch; print(torch.cuda.is_available())',
      spellcheck: 'false', 'aria-label': 'Código Python', 'data-campo': 'colab-exec-codigo',
    });

    dialogoForm({
      titulo: 'Executar job no Google Colab',
      rotuloOk: 'Iniciar execução',
      classe: 'clb-dlg',
      corpo: [
        h('p.apoio', 'Execução isolada no Colab, com teto wall-clock, timeout ocioso e auto-stop garantido. Arquivos de segredos são bloqueados.'),
        h('div.clb-grade-2',
          h('label.rotulo', autoAtivo ? 'Conta Colab' : 'Conta explícita', selConta),
          h('label.rotulo', 'Acelerador', selAcc)),
        h('label.n4t-check', chkHigh, h('span', 'High-RAM · ', ajudaHigh)),
        h('div.clb-grade-2',
          h('label.rotulo', 'Teto wall-clock (15 a 86400 s)', inpTeto),
          h('label.rotulo', 'Timeout ocioso (10 a 3600 s)', inpOcioso)),
        h('label.rotulo', 'Código Python', inpCodigo),
      ],
      enviar: async () => {
        const codigo = inpCodigo.value.trim();
        const teto = Number(inpTeto.value);
        const ocioso = Number(inpOcioso.value);
        if (!codigo) throw 'Informe o código Python para executar.';
        if (!Number.isInteger(teto) || teto < 15 || teto > 86400) throw 'Teto wall-clock deve ficar entre 15 e 86400 segundos.';
        if (!Number.isInteger(ocioso) || ocioso < 10 || ocioso > 3600) throw 'Timeout ocioso deve ficar entre 10 e 3600 segundos.';
        try {
          const payloadExec = {
            acelerador: selAcc.value,
            high_mem: !chkHigh.disabled && chkHigh.checked,
            codigo_python: codigo,
            teto_total_s: teto,
            timeout_ocioso_s: ocioso,
          };
          if (selConta.value) payloadExec.conta_id = selConta.value;
          const { dados } = await apiColab.executar(payloadExec);
          if (dados && dados.execucao) mesclarExecucao(dados.execucao);
          avisar('Execução iniciada no Colab.');
          desenhar();
          return true;
        } catch (e) {
          throw textoErroColab(e);
        }
      },
    });
  }

  // ---------- Renderização dos 5 blocos (§8.4) ----------

  function blocoCabecalhoEPolitica() {
    const ativas = st.contas.filter((c) => c && c.estado === 'ativa').length;
    const vencidas = st.contas.filter((c) => c && c.estado === 'login_vencido').length;
    const podeExecutar = st.disponivel_no_servidor && ativas > 0;
    const cliTxt = st.disponivel_no_servidor
      ? (st.cli_versao ? `google-colab-cli ${st.cli_versao}` : 'CLI pronta no servidor')
      : 'CLI ausente no servidor';

    return [
      h('header.clb-topo',
        h('div.clb-topo-txt',
          h('div.clb-topo-linha',
            h('h2', 'Google Colab (GPU / TPU)'),
            textoSeguro(cliTxt, '', 'span', 'clb-cli-meta')),
          h('p.apoio', 'Computação efêmera em contas pessoais do titular, com credenciais cifradas no Cofre v2 e reconciliação anti-órfão.')),
        h('div.clb-topo-acoes',
          botao('Atualizar', { classe: 'fantasma pequeno', icone: 'recarregar', 'data-acao': 'colab-atualizar' }, () => carregar(true)),
          botao('Executar job', {
            classe: 'pequeno', icone: 'terminal', 'data-acao': 'colab-executar',
            disabled: !podeExecutar ? true : undefined,
          }, () => abrirModalExecutar()),
          botao('Conectar conta', {
            classe: 'primario', icone: 'novo', 'data-acao': 'colab-conectar',
            disabled: !st.disponivel_no_servidor ? true : undefined,
          }, () => abrirModalConectar()))),
      h('div.clb-politica', { role: 'note', 'data-politica-colab': '1' },
        h('p.clb-politica-txt',
          st.politica.rodizio_automatico
            ? 'Todas as GPUs/TPUs liberadas com teto de tempo e auto-stop · 1ª conta vira padrão e alterna automaticamente conforme disponibilidade.'
            : 'Todas as GPUs/TPUs liberadas com teto de tempo e auto-stop · Seleção explícita por conta/área, sem rodízio automático no limite.'),
        h('div.clb-politica-flags',
          h('span', { 'data-flag': 'todas-gpus' }, st.politica.todas_gpus_liberadas ? 'GPUs/TPUs: liberadas' : 'GPUs/TPUs: restritas'),
          h('span', { 'data-flag': 'rodizio' }, st.politica.rodizio_automatico ? 'Rodízio automático: ligado' : 'Rodízio automático: desligado'))),
      !st.disponivel_no_servidor
        ? h('div.clb-aviso-indisp', { role: 'status' },
          h('strong', 'CLI oficial do Colab ainda não está instalada neste servidor.'),
          h('span', 'Instale google-colab-cli pinada (0.8.1) para conectar contas e alocar GPUs/TPUs.'))
        : null,
      h('div.clb-resumo', { role: 'list', 'aria-label': 'Resumo do Colab' },
        h('div.clb-resumo-card', { role: 'listitem', 'data-tom': vencidas > 0 ? 'atencao' : undefined },
          h('span.clb-resumo-num', `${FMT_NUMERO.format(ativas)} / ${FMT_NUMERO.format(st.contas.length)}`),
          h('span.apoio', vencidas > 0 ? `Contas (${vencidas} vencida(s))` : 'Contas ativas')),
        h('div.clb-resumo-card', { role: 'listitem' },
          h('span.clb-resumo-num', FMT_NUMERO.format(st.sessoes_ativas.length)),
          h('span.apoio', 'Sessões ativas')),
        h('div.clb-resumo-card', { role: 'listitem' },
          h('span.clb-resumo-num', FMT_NUMERO.format(st.execucoes_recentes.length)),
          h('span.apoio', 'Execuções recentes'))),
    ];
  }

  function cartaoConta(c) {
    const id = txt(c.id);
    const est = txt(c.estado, 'ativa');
    const padroes = padroesDaConta(id);
    const ehVencida = est === 'login_vencido';
    const ehPausada = est === 'pausada';
    const emConferencia = conferindo.has(id);
    const medidoEm = c.cu_medido_em ? tempoRelativo(new Date(paraMs(c.cu_medido_em)).toISOString()) : '';
    const limitesTxt = `Teto ${Number(c.teto_padrao_min) || 30} min · Ocioso ${Number(c.timeout_ocioso_padrao_s) || 120} s · Máx. ${Number(c.max_sessoes_simultaneas) || 2} sessões`;

    const resumoLinha = [
      formatarCUs(c.cu_saldo, c.cu_taxa_hora),
      nomeArea(c.area_id),
    ].filter(Boolean).join(' · ');

    const acoesSec = [
      !ehVencida
        ? botao(emConferencia ? 'Conferindo…' : 'Conferir', {
          classe: 'fantasma pequeno', icone: 'recarregar', 'data-acao': 'colab-conferir',
          disabled: emConferencia ? true : undefined,
        }, () => acionarConferir(c))
        : null,
      botao('Definir padrão da área', { classe: 'fantasma pequeno', 'data-acao': 'colab-padrao' }, () => abrirModalPadrao(c)),
      botao('Editar tetos', { classe: 'fantasma pequeno', icone: 'editar', 'data-acao': 'colab-editar' }, () => abrirModalEditar(c)),
      !ehVencida
        ? botao('Reautenticar', { classe: 'fantasma pequeno', 'data-acao': 'colab-reautenticar' }, () => acionarReautenticar(c))
        : null,
      botao(ehPausada ? 'Retomar' : 'Pausar', { classe: 'fantasma pequeno', 'data-acao': 'colab-pausar' }, () => acionarPausar(c)),
      botao('Remover', { classe: 'perigo pequeno', icone: 'lixeira', 'data-acao': 'colab-remover' }, () => acionarRemover(c)),
    ].filter(Boolean);

    return h('article.clb-conta', { 'data-colab-conta': id, 'data-estado-conta': est },
      h('div.clb-conta-cab',
        h('div.clb-conta-id',
          textoSeguro(c.apelido, id, 'strong', 'clb-conta-nome'),
          h('span.clb-conta-slug', textoSeguro(c.perfil_slug, id)),
          h('span.clb-conta-resumo', resumoLinha)),
        h('div.clb-conta-selos',
          seloConta(est),
          ...padroes.map((p) => h('span.selo.marca', { 'data-padrao-area': txt(p.area_id) },
            p.area_id === '*' ? 'Padrão global' : ['Padrão: ', textoSeguro(p.area_id)])))),
      ehVencida
        ? h('p.clb-conta-alerta', { role: 'status' },
          'Sessão vencida. Reautentique para voltar a usar esta conta (novas execuções automáticas alternam para outra disponível).')
        : null,
      c.motivo_estado
        ? h('p.clb-conta-erro', 'Motivo: ', textoSeguro(c.motivo_estado))
        : null,
      h('div.clb-acoes',
        ehVencida
          ? botao('Reautenticar', { classe: 'primario pequeno', 'data-acao': 'colab-reautenticar' }, () => acionarReautenticar(c))
          : botao(emConferencia ? 'Conferindo…' : 'Conferir', {
            classe: 'primario pequeno', icone: 'recarregar', 'data-acao': 'colab-conferir',
            disabled: emConferencia ? true : undefined,
          }, () => acionarConferir(c)),
        h('details.clb-mais-menu',
          h('summary', { 'aria-label': `Mais ações para ${c.apelido || id}` }, '⋯'),
          h('div.clb-mais-corpo', ...acoesSec.filter((b) => ehVencida || b.getAttribute('data-acao') !== 'colab-conferir')))),
      h('details.clb-detalhes',
        h('summary', 'Detalhes'),
        h('dl.clb-meta',
          h('div.clb-meta-par',
            h('dt', 'Conta Google'),
            h('dd.mono', textoSeguro(c.identificacao_mascarada, 'Não identificada'))),
          h('div.clb-meta-par',
            h('dt', 'Compute Units'),
            h('dd',
              h('span.clb-cu-val', formatarCUs(c.cu_saldo, c.cu_taxa_hora)),
              medidoEm ? h('span.apoio', ` (${medidoEm})`) : null)),
          h('div.clb-meta-par',
            h('dt', 'Área vinculada'),
            h('dd', textoSeguro(nomeArea(c.area_id)))),
          h('div.clb-meta-par',
            h('dt', 'Limites e API'),
            h('dd', limitesTxt, c.usar_public_api ? ' · Public API' : '')))));
  }

  function blocoContas() {
    return h('section.clb-secao', { 'aria-label': 'Contas pessoais Google Colab', 'data-bloco': 'contas' },
      h('div.clb-secao-cab',
        h('h3', 'Contas pessoais'),
        h('span.apoio', 'Uso estritamente individual do titular, sem compartilhamento com o time.')),
      st.contas.length
        ? h('div.clb-contas', ...st.contas.map((c) => cartaoConta(c)))
        : vazioN4(
          'Nenhuma conta Google Colab conectada',
          'Conecte uma conta Google pessoal para executar GPUs e TPUs efêmeras sob teto de tempo e auto-stop garantido.',
          st.disponivel_no_servidor
            ? botao('Conectar conta Google Colab', { classe: 'primario', icone: 'novo', 'data-acao': 'colab-conectar-vazio' }, () => abrirModalConectar())
            : null));
  }

  function blocoSessoes() {
    return h('section.clb-secao', { 'aria-label': 'Sessões ativas e reconciliação', 'data-bloco': 'sessoes' },
      h('div.clb-secao-cab',
        h('h3', 'Sessões ativas e reconciliação'),
        h('span.apoio', 'Sessões órfãs do CorpPane são encerradas automaticamente; sessões externas só param sob ação manual.')),
      st.sessoes_ativas.length
        ? h('div.clb-lista', ...st.sessoes_ativas.map((s) => {
          const orig = txt(s.origem, 'corppane').toLowerCase() === 'externa' ? 'externa' : 'corppane';
          const ep = txt(s.endpoint || s.endpoint_remoto);
          const conta = contaPorId(s.conta_id);
          const nomeConta = conta ? `${txt(conta.apelido, conta.perfil_slug)} (${txt(conta.perfil_slug)})` : txt(s.perfil_slug || s.conta_id);
          const acc = txt(s.acelerador || s.hardware, 'CPU');
          const detalheHw = [s.shape, s.variant].filter(Boolean).join(' · ');
          return h('article.clb-sessao', { 'data-colab-sessao': ep, 'data-origem-sessao': orig },
            h('div.clb-sessao-info',
              h('div.clb-sessao-topo',
                h(`span.selo.${orig === 'externa' ? 'vez' : 'marca'}`, orig === 'externa' ? 'Externa' : 'CorpPane'),
                textoSeguro(acc, 'CPU', 'span', 'clb-acc'),
                detalheHw ? textoSeguro(detalheHw, '', 'span', 'apoio') : null,
                h('span.apoio', textoSeguro(nomeConta))),
              h('div.clb-sessao-sub',
                h('span.mono', textoSeguro(ep, 'sem endpoint')),
                s.sessao_colab ? h('span.mono', textoSeguro(s.sessao_colab)) : null,
                s.iniciada_em ? h('span.num', formatarDuracao(s.iniciada_em, null)) : null,
                orig === 'externa' ? h('span', 'Aberta fora do CorpPane') : null)),
            h('div.clb-sessao-acoes',
              botaoDoisCliques('Encerrar', 'Confirmar encerrar', () => acionarEncerrarSessao(s), {
                classe: 'perigo pequeno', icone: 'parar', 'data-acao': 'colab-encerrar-sessao',
              })));
        }))
        : h('p.clb-vazio-inline', { 'data-estado': 'vazio' }, 'Nenhuma sessão ativa reportada agora.'));
  }

  let filtroExec = 'todas'; // todas | ativas | erros

  function blocoExecucoes() {
    const execs = st.execucoes_recentes.filter((ex) => {
      const est = txt(ex && ex.estado);
      if (filtroExec === 'ativas') return ESTADOS_EXEC_ATIVOS.includes(est);
      if (filtroExec === 'erros') return est === 'erro' || est === 'falhou' || est === 'orfa_encerrada' || Boolean(ex && ex.motivo_erro);
      return true;
    });
    const chipsFiltro = st.execucoes_recentes.length
      ? h('div.clb-exec-filtros', { role: 'group', 'aria-label': 'Filtrar execuções' },
        [['todas', 'Todas'], ['ativas', 'Ativas'], ['erros', 'Erros']].map(([v, r]) => botao(r, {
          classe: filtroExec === v ? 'primario pequeno' : 'fantasma pequeno',
          'aria-pressed': filtroExec === v ? 'true' : 'false',
          'data-acao': `colab-filtro-${v}`,
        }, () => { filtroExec = v; desenhar(); })))
      : null;

    return h('section.clb-secao', { 'aria-label': 'Execuções recentes', 'data-bloco': 'execucoes' },
      h('div.clb-secao-cab',
        h('h3', 'Execuções recentes'),
        h('span.apoio', 'Últimas 30 execuções · saída redigida e protegida contra caracteres ocultos.'),
        chipsFiltro),
      execs.length
        ? h('div.clb-lista', ...execs.map((ex) => {
          const id = txt(ex.id);
          const est = txt(ex.estado);
          const ativa = ESTADOS_EXEC_ATIVOS.includes(est);
          const emCancel = cancelando.has(id);
          const conta = contaPorId(ex.conta_id);
          const nomeConta = conta ? txt(conta.apelido, conta.perfil_slug) : txt(ex.perfil_slug || ex.conta_id);
          const origRot = ROTULO_ORIGEM_EXEC[txt(ex.origem)] || txt(ex.origem, 'API');
          const aberto = abertosSaida.has(id);
          const temSaida = typeof ex.saida_resumo === 'string' && ex.saida_resumo.length > 0;
          const carregSaida = carregandoSaida.has(id);
          const erroSaida = errosSaida.get(id);

          const detalhe = h('details.clb-detalhe', { open: aberto ? true : undefined, 'data-exec-detalhe': id },
            h('summary.clb-detalhe-sum', { 'data-acao': 'colab-toggle-saida' }, 'Saída redigida'),
            h('div.clb-detalhe-corpo',
              carregSaida ? h('p.apoio', 'Carregando saída redigida…') : null,
              erroSaida ? h('p.alerta', { role: 'alert' }, erroSaida) : null,
              !carregSaida && !erroSaida
                ? (temSaida
                  ? preSaidaSegura(ex.saida_resumo, `Saída redigida da execução ${id}`)
                  : h('p.apoio', 'Nenhuma saída registrada para esta execução.'))
                : null,
              h('div.acoes',
                botao('Atualizar saída', {
                  classe: 'fantasma pequeno', icone: 'recarregar', 'data-acao': 'colab-recarregar-saida',
                  disabled: carregSaida ? true : undefined,
                }, () => carregarSaidaExecucao(ex)))));

          detalhe.addEventListener('toggle', () => {
            if (detalhe.open) {
              const jaAberto = abertosSaida.has(id);
              abertosSaida.add(id);
              if (!jaAberto && !temSaida && !ex._saida_carregada) carregarSaidaExecucao(ex);
            } else {
              abertosSaida.delete(id);
            }
          });

          return h('article.clb-exec', { 'data-colab-execucao': id, 'data-estado-exec': est },
            h('div.clb-exec-cab',
              h('div.clb-exec-id',
                seloExecucao(est),
                textoSeguro(ex.acelerador, 'CPU', 'span', 'clb-acc'),
                ex.high_mem ? h('span.apoio', 'High-RAM') : null,
                h('span', textoSeguro(nomeConta)),
                h('span.apoio', origRot)),
              ativa
                ? botao(emCancel ? 'Cancelando…' : 'Cancelar', {
                  classe: 'perigo pequeno', icone: 'parar', 'data-acao': 'colab-cancelar-exec',
                  disabled: emCancel ? true : undefined,
                }, () => acionarCancelarExecucao(ex))
                : null),
            h('div.clb-exec-meta',
              h('span.num', `Duração: ${formatarDuracao(ex.iniciada_em, ex.encerrada_em)}`),
              ex.iniciada_em ? h('span', `Início: ${quando(ex.iniciada_em)}`) : null,
              ex.codigo_saida !== null && ex.codigo_saida !== undefined ? h('span.mono', `saída ${ex.codigo_saida}`) : null,
              h('span.mono', textoSeguro(id))),
            ex.motivo_erro ? h('p.clb-conta-erro', 'Erro: ', textoSeguro(ex.motivo_erro)) : null,
            detalhe);
        }))
        : h('p.clb-vazio-inline', { 'data-estado': 'vazio' },
          st.execucoes_recentes.length ? 'Nenhuma execução neste filtro.' : 'Nenhuma execução recente registrada.'));
  }

  function desenhar() {
    if (destruido) return;
    if (st.situacao === 'inicial' || st.situacao === 'carregando') {
      const esq = esqueleto(3);
      esq.setAttribute('data-estado', 'carregando');
      limpar(wrap, esq);
      return;
    }
    if (st.situacao === 'erro') {
      limpar(wrap, blocoErroN4(st.erro, () => carregar(true)));
      return;
    }
    limpar(wrap,
      ...blocoCabecalhoEPolitica(),
      blocoContas(),
      blocoSessoes(),
      blocoExecucoes());
  }

  desenhar();

  return {
    recarregar: () => carregar(true),
    aplicarEventoSse,
    obterEstado: () => ({
      situacao: st.situacao,
      disponivel_no_servidor: st.disponivel_no_servidor,
      cli_versao: st.cli_versao,
      politica: { ...st.politica },
      contas: [...st.contas],
      padroes_area: [...st.padroes_area],
      sessoes_ativas: [...st.sessoes_ativas],
      execucoes_recentes: [...st.execucoes_recentes],
    }),
    destruir() {
      destruido = true;
      if (ctl) ctl.abort();
      ctl = null;
      conferindo.clear();
      cancelando.clear();
      abertosSaida.clear();
      carregandoSaida.clear();
      errosSaida.clear();
      limpar(el);
    },
  };
}
