// Vista Agenda (Orquestração dedicada): 5 sub-vistas exatas:
// Tarefas, Agendados, Rotinas, Scripts e Webhooks & Eventos (/agenda/gatilhos).
//
// Contrato HTTP: o que o backend de feat/nucleo-agenda-gatilhos-20261129 (707935c) e a
// ESPEC-GATILHOS-WEBHOOKS.md aceitam e devolvem: nomes de campo do Rust (modo_auth,
// prefixos, teto_hora, gatilho_evento, tem_webhook…) e horas em ms desde a época.
// A leitura também tolera os nomes anunciados na (tipo_auth, limite_hora…).
// Nenhum domínio fixo: a URL pública vem de base_url_publica + url_relativa.

import { h, botao, limpar } from '../dom.js';
import { estado, emitir, ehSoApps, ouvir, sinalAreaAtual, geracaoValida, podeEscrever, podeMudarEmpresa } from '../estado.js';
import { api, chamar, novaChave, ehIndisponivel, mensagemAmigavel } from '../api.js';
import { confirmar, avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { esqueleto, estadoVazio } from '../vistas.js';
import {
  txt, tempoRelativo, dolar, milhar, tokensCurto, custoAproximado, gastoEfetivo, textoGastoCurto, dicaGasto, pctSemanaDe,
} from '../util.js';
import { abrirDialogoGastoTarefaModal } from './gasto-dialogo.js';
import * as N3 from './n3b-agenda.js';
import { garantirCss } from './n3b-base.js';
import { capturarDetalhesAbertos, restaurarDetalhesAbertos } from './dom-patch.js';

export const SUBVISTAS_AGENDA = [
  ['tarefas', 'Tarefas'],
  ['agendados', 'Agendados'],
  ['rotinas', 'Rotinas'],
  ['scripts', 'Scripts'],
  ['gatilhos', 'Webhooks & Eventos'],
];

/** Modos aceitos por ModoAuthWebhook::de_str no backend (o primeiro é o padrão do formulário). */
export const MODOS_AUTH_FONTE = [
  ['hmac_padrao', 'HMAC padrão'],
  ['hmac_github', 'HMAC do GitHub'],
  ['hmac_stripe', 'HMAC do Stripe'],
  ['bearer', 'Bearer (Authorization)'],
  ['header_secreto', 'Cabeçalho secreto'],
  ['path_token', 'Token no caminho'],
];

/** Ação da regra fan-out → campo obrigatório de acao_config (validar_e_preparar_config_acao). */
export const ACOES_REGRA = [
  ['caixa', 'Pedido na Caixa', 'texto', 'Texto do pedido', 'Texto do pedido que cai na Caixa (até 4000 caracteres)'],
  ['criar_tarefa', 'Criar tarefa', 'titulo', 'Título da tarefa', 'Título da tarefa criada (até 160 caracteres)'],
  ['webhook_saida', 'Webhook de saída', 'url', 'URL de destino', 'URL http(s) pública de destino, porta 80 ou 443'],
];

/** Repetição de agendado: 0, ou de 60 a 43200 minutos (REPETIR_MIN..=REPETIR_MAX). */
const REPETICOES = [
  ['0', 'Uma vez'],
  ['60', 'A cada hora'],
  ['1440', 'Todo dia'],
  ['10080', 'Toda semana'],
];

// Sub-vista → grupo de dados (Rotinas e Scripts vêm do mesmo GET /api/orq/rotinas-so).
const GRUPO = { tarefas: 'tarefas', agendados: 'agendados', rotinas: 'rotinas', scripts: 'rotinas', gatilhos: 'gatilhos' };
const SUBS_DO_GRUPO = { tarefas: ['tarefas'], agendados: ['agendados'], rotinas: ['rotinas', 'scripts'], gatilhos: ['gatilhos'] };
const CHAVES_DO_GRUPO = {
  tarefas: ['tarefas'],
  agendados: ['agendados'],
  rotinas: ['rotinas', 'c6Scripts', 'c6Rotinas'],
  gatilhos: ['fontes', 'entregas', 'eventos', 'chaves', 'regras'],
};
/** Rajada de eventos no SSE vira uma recarga só. */
const ESPERA_EVENTO_MS = 700;

const enc = (v) => encodeURIComponent(String(v));

const agendaApi = {
  mandarAgendadoAgora: (id) => chamar(`/api/orq/agendados/${enc(id)}/mandar-agora`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  cancelarAgendado: (id) => chamar(`/api/orq/agendados/${enc(id)}/cancelar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  atualizarRotina: (id, corpo) => chamar(`/api/orq/rotinas-so/${enc(id)}`, { metodo: 'PATCH', corpo, chave: novaChave() }),
  alternarRotina: (id, ligada) => chamar(`/api/orq/rotinas-so/${enc(id)}/alternar`, { metodo: 'POST', corpo: { ligada }, chave: novaChave() }),
  rodarRotina: (id) => chamar(`/api/orq/rotinas-so/${enc(id)}/rodar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  execucoesRotina: (id, sinal) => chamar(`/api/orq/rotinas-so/${enc(id)}/execucoes?limite=25`, { sinal }),
  criarWebhookRotina: (id) => chamar(`/api/orq/rotinas-so/${enc(id)}/webhook`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  apagarWebhookRotina: (id) => chamar(`/api/orq/rotinas-so/${enc(id)}/webhook`, { metodo: 'DELETE', chave: novaChave() }),
  criarFonte: (corpo) => chamar('/api/orq/webhooks/fontes', { metodo: 'POST', corpo, chave: novaChave() }),
  atualizarFonte: (id, corpo) => chamar(`/api/orq/webhooks/fontes/${enc(id)}`, { metodo: 'PATCH', corpo, chave: novaChave() }),
  rotacionarFonte: (id) => chamar(`/api/orq/webhooks/fontes/${enc(id)}/rotacionar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  apagarFonte: (id) => chamar(`/api/orq/webhooks/fontes/${enc(id)}`, { metodo: 'DELETE', chave: novaChave() }),
  entregas: (sinal) => chamar('/api/orq/webhooks/entregas?limite=50', { sinal }),
  reenviarEntrega: (id) => chamar(`/api/orq/webhooks/entregas/${enc(id)}/reenviar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  eventos: (sinal) => chamar('/api/orq/eventos?limite=50', { sinal }),
  simularEvento: (corpo) => chamar('/api/orq/eventos/simular', { metodo: 'POST', corpo, chave: novaChave() }),
  chavesEvento: (sinal) => chamar('/api/orq/eventos/chaves', { sinal }),
  criarChaveEvento: (corpo) => chamar('/api/orq/eventos/chaves', { metodo: 'POST', corpo, chave: novaChave() }),
  apagarChaveEvento: (id) => chamar(`/api/orq/eventos/chaves/${enc(id)}`, { metodo: 'DELETE', chave: novaChave() }),
  criarRegra: (corpo) => chamar('/api/orq/gatilhos/regras', { metodo: 'POST', corpo, chave: novaChave() }),
  atualizarRegra: (id, corpo) => chamar(`/api/orq/gatilhos/regras/${enc(id)}`, { metodo: 'PATCH', corpo, chave: novaChave() }),
  apagarRegra: (id) => chamar(`/api/orq/gatilhos/regras/${enc(id)}`, { metodo: 'DELETE', chave: novaChave() }),
  c6Scripts: (q, sinal) => chamar(`/api/v1/agenda/scripts${q ? `?${q}` : ''}`, { sinal }),
  c6Rotinas: (q, sinal) => chamar(`/api/v1/agenda/rotinas${q ? `?${q}` : ''}`, { sinal }),
  c6Passkeys: (sinal) => chamar('/api/v1/config/conta/passkeys', { sinal }),
};

// ---------- Leitura tolerante do contrato ----------

/** Primeiro valor presente entre as chaves (aceita os dois vocabulários do contrato). */
function ler(o, ...chaves) {
  if (!o || typeof o !== 'object') return undefined;
  for (const k of chaves) {
    const v = o[k];
    if (v !== undefined && v !== null && v !== '') return v;
  }
  return undefined;
}

function listaDe(d, chave) {
  if (d && Array.isArray(d[chave])) return d[chave];
  return Array.isArray(d) ? d : [];
}

export function ehRotinaScript(r) {
  return Boolean(r && (r.modo === 'script' || r.tipo === 'script' || r.eh_script === true));
}

/** Hora do backend (ms desde a época; aceita segundos e texto ISO) → ms, ou NaN. */
export function paraMs(v) {
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) return NaN;
    return Math.abs(v) < 1e11 ? v * 1000 : v;
  }
  if (typeof v === 'string') {
    const s = v.trim();
    if (!s) return NaN;
    if (/^-?\d+$/.test(s)) return paraMs(Number(s));
    const t = Date.parse(s);
    return Number.isFinite(t) ? t : NaN;
  }
  return NaN;
}

/** "há 5 min" pro passado, "em 3 h" pro futuro, vazio quando não é hora. */
export function rotuloTempo(v, agora = Date.now()) {
  const t = paraMs(v);
  const d = new Date(t);
  if (!Number.isFinite(t) || !Number.isFinite(d.getTime())) return '';
  const s = Math.round((t - agora) / 1000);
  if (s >= 45) {
    const m = Math.round(s / 60);
    if (m < 60) return `em ${m} min`;
    const hh = Math.round(m / 60);
    if (hh < 24) return `em ${hh} h`;
    return `em ${Math.round(hh / 24)} d`;
  }
  return tempoRelativo(d.toISOString(), agora);
}

function rotuloIntervalo(min) {
  const n = Number(min);
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n % 1440 === 0) return n === 1440 ? 'todo dia' : `a cada ${n / 1440} dias`;
  if (n % 60 === 0) return n === 60 ? 'a cada hora' : `a cada ${n / 60} h`;
  return `a cada ${n} min`;
}

/** Slug a partir do nome: minúsculas sem acento, números e hífen. */
export function slugDeNome(nome) {
  return String(nome || '')
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+/, '')
    .slice(0, 40)
    .replace(/-+$/, '');
}

/** Regra do backend (rotinas_so::slug_valido), no teto que a mensagem dele anuncia (40). */
export function slugFonteValido(s) {
  return /^[a-z0-9][a-z0-9_-]{1,39}$/.test(String(s || ''));
}

/** acao_config da regra: o campo obrigatório da ação + o JSON extra (opcional). */
export function montarAcaoConfig(tipo, valor, extra = '') {
  const acao = ACOES_REGRA.find((a) => a[0] === tipo);
  if (!acao) return { erro: 'Ação de regra inválida.' };
  let config = {};
  const bruto = String(extra || '').trim();
  if (bruto) {
    let obj;
    try {
      obj = JSON.parse(bruto);
    } catch {
      return { erro: 'Config JSON inválida.' };
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return { erro: 'Config JSON precisa ser um objeto.' };
    config = { ...obj };
  }
  const v = String(valor || '').trim();
  if (v) config[acao[2]] = v;
  const campo = config[acao[2]];
  if (typeof campo !== 'string' || !campo.trim()) return { erro: `Preencha: ${acao[3]}.` };
  return { config };
}

export function juntarUrl(base, caminho) {
  const b = txt(base).replace(/\/+$/, '');
  const c = txt(caminho);
  if (!b) return c;
  if (!c) return b;
  return c.startsWith('/') ? `${b}${c}` : `${b}/${c}`;
}

export function normalizarFonte(f) {
  const slug = txt(ler(f, 'slug'));
  const modo = txt(ler(f, 'modo_auth', 'tipo_auth'));
  const caminho = modo === 'path_token' ? '/api/orq/webhooks/gatilho/<token>' : slug ? `/api/orq/webhooks/fontes/${slug}` : '';
  return {
    id: f && f.id,
    slug,
    nome: txt(ler(f, 'nome', 'slug', 'id')),
    descricao: txt(ler(f, 'descricao')),
    modo,
    cabecalho: txt(ler(f, 'header_nome', 'cabecalho_secreto')),
    dica: txt(ler(f, 'segredo_dica', 'segredo_mascarado')),
    evento: txt(ler(f, 'evento_base', 'evento_fixo')) || (slug ? `externo.${slug}` : ''),
    urlRelativa: txt(ler(f, 'url_relativa')) || caminho,
    teto: ler(f, 'teto_hora', 'limite_hora'),
    ativa: !f || f.ativa !== false,
    entregas: ler(f, 'total_entregas'),
    ultimo: ler(f, 'ultimo_recebido_em'),
  };
}

function situacaoRotina(r) {
  if (r.proposta || r.aguardando_aprovacao === true) return 'pendente';
  if (r.rodando_desde) return 'rodando';
  if (r.ligada === false || r.situacao === 'pausada') return 'pausada';
  if (r.alarme_ativo) return 'alarme';
  return txt(r.situacao, 'ativo');
}

function ultimaLinha(log, max = 160) {
  const linhas = txt(log).split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  const l = linhas.length ? linhas[linhas.length - 1] : '';
  return l.length > max ? `${l.slice(0, max - 1)}…` : l;
}

function agoraNoCampo(d = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

// ---------- Peças visuais ----------

function textoSeguro(valor, fallback = '') {
  const sp = h('span');
  revelarEm(sp, txt(valor, fallback));
  return sp;
}

const SELO_OK = new Set(['ativo', 'ativa', 'ok', 'concluida', 'concluída', 'aprovada', 'entregue', 'aceito', 'aceita', 'agendado', 'armado', 'sucesso', 'enviado']);
const SELO_ERRO = new Set(['falhou', 'falha', 'erro', 'recusada', 'rejeitado', 'cancelado', 'alarme', 'timeout', 'expirou', 'invalida', 'inválida']);
const SELO_VEZ = new Set(['pendente', 'esperando', 'aguardando', 'pausada', 'dry_run', 'dry-run', 'rodando', 'mandando', 'andamento', 'fazendo']);

function selo(st, padrao = 'ativo') {
  const s = (txt(st, padrao) || padrao).toLowerCase();
  if (/^2\d\d$/.test(s) || SELO_OK.has(s)) return h('span.selo.ok', s);
  if (/^[45]\d\d$/.test(s) || SELO_ERRO.has(s)) return h('span.selo.erro', s);
  if (SELO_VEZ.has(s)) return h('span.selo.vez', s);
  return h('span.selo', s);
}

async function copiarTexto(texto, rotulo = 'Copiado.') {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(String(texto));
      avisar(rotulo);
      return;
    }
  } catch { /* cai no aviso abaixo */ }
  avisar('Selecione e copie o valor exibido.');
}

export class VistaAgenda {
  constructor(raiz) {
    this.raiz = raiz;
    this.subvista = 'tarefas';
    this.gerDados = estado.geracaoArea;
    this.dados = this._dadosVazios();
    this.situacao = {};
    this.stChave = {};
    this.erroChave = {};
    this.seq = {};
    this.velhos = new Set();
    this.segredoUnico = null;
    this.execucoesPorRotina = new Map();
    this.rotinaEditando = null;
    this.ultimaSimulacao = null;
    this.abaGatilho = 'fontes';
    this.formGatilhoAberto = { fontes: false, regras: false, chaves: false };
    this.filtroRecentes = 'todos';
    this.objTarefaAberto = false;
    this.rascunhos = new Map();
    this.enviando = new Set();
    this.tmrEvento = null;
    this.gruposEvento = new Set();
    this.corpo = h('div.lista');
    this.abas = new Map();

    const barra = h('div.sub-abas', { role: 'tablist', 'aria-label': 'Sub-vistas de Agenda' },
      SUBVISTAS_AGENDA.map(([id, rot]) => {
        const b = h('button.sub-aba', {
          type: 'button',
          role: 'tab',
          'aria-selected': id === this.subvista ? 'true' : 'false',
          'data-subvista': id,
        }, rot);
        b.addEventListener('click', () => this.definirSubvista(id));
        this.abas.set(id, b);
        return b;
      }),
    );

    this.btVerIdeias = botao('Ver ideias', { classe: 'fantasma pequeno', icone: 'ideias', 'data-acao': 'agenda-ver-ideias' }, () => emitir('navegar', { vista: 'ideias' }));
    this.btVerIdeias.hidden = ehSoApps();

    limpar(raiz,
      h('div.vista-cab',
        h('h1', 'Agenda'),
        h('div.acoes',
          this.btVerIdeias,
          botao('Atualizar', { classe: 'pequeno', icone: 'recarregar' }, () => this.carregarSubvista(this.subvista, true)),
        ),
      ),
      barra,
      this.corpo,
    );

    // SSE agenda.evento / agenda.execucao (main.js) → recarga com espera curta, sem perder o que se digita.
    ouvir('agenda-evento', () => this._aoEventoAgenda());
    // O executor de tarefas terminou (orq.atualizado · tarefas.executadas): relê a fila desta área,
    // e a mudança pedida sai de "esperando o executor" sem a pessoa apertar Atualizar.
    ouvir('n4t-evento', (ev) => {
      const d = ev && ev.nome === 'orq.atualizado' && ev.dados;
      if (d && d.tipo === 'tarefas.executadas' && (!d.area || d.area === estado.areaAtiva)) this._aoEventoAgenda(['tarefas']);
    });
    // PS-C2: troca de área zera tudo; só busca de novo se a Agenda estiver na tela.
    ouvir('area-trocada', () => {
      this._conferirGeracao();
      if (this._visivel()) this.render();
      else limpar(this.corpo);
    });
    // sair / 401 (limparEstado): some com dados e segredo exibido 1x, sem buscar nada.
    ouvir('estado-limpo', () => {
      this._conferirGeracao();
      limpar(this.corpo);
    });
  }

  _dadosVazios() {
    return { tarefas: null, agendados: null, rotinas: null, c6Scripts: null, c6Rotinas: null, c6Passkeys: null, fontes: null, entregas: null, eventos: null, chaves: null, regras: null };
  }

  /** Geração nova (troca de área, sair, 401): nada da anterior sobrevive. */
  _conferirGeracao() {
    if (this.gerDados === estado.geracaoArea) return;
    this.gerDados = estado.geracaoArea;
    this.dados = this._dadosVazios();
    this.situacao = {};
    this.stChave = {};
    this.erroChave = {};
    this.seq = {};
    if (this.n3b) {
      if (this.n3b.c6Sel instanceof Set) this.n3b.c6Sel.clear();
      this.n3b.c6Erro = null;
      this.n3b.c6Filtro = 'todos';
      this.n3b.c6AprovandoId = null;
      if (this.n3b.c6Rodando instanceof Set) this.n3b.c6Rodando.clear();
      this.n3b.paginas = {};
      this.n3b.filtrosPag = {};
      this.n3b.abertos = {};
      if (this.n3b.c6Dlg && this.n3b.c6Dlg.open) {
        try { this.n3b.c6Dlg.close(); } catch { /* */ }
      }
      this.n3b.c6Dlg = null;
    }
    this.velhos.clear();
    this.segredoUnico = null;
    this.execucoesPorRotina.clear();
    this.rotinaEditando = null;
    this.ultimaSimulacao = null;
    this.rascunhos.clear();
    this.enviando.clear();
    clearTimeout(this.tmrEvento);
    this.tmrEvento = null;
    this.gruposEvento.clear();
  }

  _marca() {
    return { ger: estado.geracaoArea, area: estado.areaAtiva, subvista: this.subvista };
  }

  _marcaValida(m) {
    return geracaoValida(m.ger, m.area) && this.gerDados === m.ger;
  }

  _visivel() {
    const r = this.raiz;
    if (!r || !r.isConnected) return false;
    return typeof r.getClientRects !== 'function' || r.getClientRects().length > 0;
  }

  /** Evento do servidor: os grupos ficam velhos e o que está na tela relê, com espera curta (junta rajadas). */
  _aoEventoAgenda(grupos = Object.keys(SUBS_DO_GRUPO)) {
    if (!Object.keys(this.situacao).length) return;
    for (const g of grupos) this.gruposEvento.add(g);
    clearTimeout(this.tmrEvento);
    this.tmrEvento = setTimeout(() => {
      this.tmrEvento = null;
      for (const g of this.gruposEvento) this.velhos.add(g);
      this.gruposEvento.clear();
      if (this._visivel() && this.velhos.has(GRUPO[this.subvista])) this.carregarSubvista(this.subvista, true, { silencioso: true });
    }, ESPERA_EVENTO_MS);
  }

  definirSubvista(id) {
    this._conferirGeracao();
    if (!SUBVISTAS_AGENDA.some((x) => x[0] === id)) id = 'tarefas';
    this.subvista = id;
    estado.subvista.agenda = id;
    for (const [k, bt] of this.abas) bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
    if (typeof history !== 'undefined' && typeof location !== 'undefined' && estado.vista === 'agenda' && !estado.sessaoAberta) {
      const alvo = id === 'gatilhos' ? '/agenda/gatilhos' : `/agenda/${id}`;
      if (location.pathname !== alvo) history.replaceState(null, '', alvo);
    }
    if (this.velhos.has(GRUPO[id])) this.carregarSubvista(id, true, { silencioso: true });
    else this.carregarSubvista(id, false);
    this.render();
  }

  async carregarSubvista(id, forcar = false, opcoes = {}) {
    this._conferirGeracao();
    if (!estado.eu) return; // deslogado (sair/401): nada de buscar, senão 401 → limpar → buscar em laço
    const grupo = GRUPO[id] || 'tarefas';
    const atual = this.situacao[id];
    if (!forcar && (atual === 'ok' || atual === 'carregando' || atual === 'atualizando')) return;
    this.velhos.delete(grupo);
    const marca = this._marca();
    const sinal = sinalAreaAtual();
    const seq = (this.seq[grupo] || 0) + 1;
    this.seq[grupo] = seq;
    const chaves = CHAVES_DO_GRUPO[grupo];
    const tinhaDados = chaves.some((k) => this.dados[k] != null);
    for (const s of SUBS_DO_GRUPO[grupo]) this.situacao[s] = tinhaDados ? 'atualizando' : 'carregando';
    this.render();

    // PS-C2: resposta de outra área, de outra geração ou de um pedido mais velho não toca em nada.
    const valido = () => this._marcaValida(marca) && this.seq[grupo] === seq;
    const st = {};
    const tentar = async (chave, fn) => {
      try {
        const { dados } = await fn();
        if (!valido()) return;
        this.dados[chave] = dados;
        delete this.erroChave[chave];
        st[chave] = 'ok';
      } catch (e) {
        if (e && e.name === 'AbortError') return;
        if (!valido()) return;
        this.erroChave[chave] = e;
        st[chave] = ehIndisponivel(e) ? 'indisponivel' : 'erro';
      }
    };

    const area = marca.area;
    if (grupo === 'tarefas') await tentar('tarefas', () => api.orqTarefas(area, sinal));
    else if (grupo === 'agendados') await tentar('agendados', () => api.orqAgendados(area, sinal));
    else if (grupo === 'rotinas') {
      const qC6 = podeMudarEmpresa() ? 'todas=1&limite=200' : 'limite=200';
      const tarefasRot = [
        tentar('rotinas', () => api.orqRotinasSo(area, sinal)),
        tentar('c6Scripts', () => agendaApi.c6Scripts(qC6, sinal)),
        tentar('c6Rotinas', () => agendaApi.c6Rotinas(qC6, sinal)),
      ];
      if (podeMudarEmpresa()) {
        tarefasRot.push(agendaApi.c6Passkeys(sinal).then(({ dados }) => {
          if (!valido()) return;
          this.dados.c6Passkeys = Array.isArray(dados && dados.passkeys) ? dados.passkeys.length : null;
        }).catch(() => {
          // Falha transitória ou rota 404/501: zera leitura anterior para não manter aviso obsoleto.
          if (valido()) this.dados.c6Passkeys = null;
        }));
      }
      await Promise.all(tarefasRot);
    } else {
      await Promise.all([
        tentar('fontes', () => api.orqWebhookFontes(sinal)),
        tentar('entregas', () => agendaApi.entregas(sinal)),
        tentar('eventos', () => agendaApi.eventos(sinal)),
        tentar('chaves', () => agendaApi.chavesEvento(sinal)),
        tentar('regras', () => api.orqGatilhoRegras(sinal)),
      ]);
    }
    if (!valido()) return;

    for (const k of chaves) if (st[k]) this.stChave[k] = st[k];
    const sts = chaves.map((k) => st[k]).filter(Boolean);
    let fim = 'erro';
    if (sts.includes('ok')) fim = 'ok';
    else if (sts.length && sts.every((x) => x === 'indisponivel')) fim = 'indisponivel';
    if (fim === 'erro' && tinhaDados) {
      fim = 'ok';
      if (!opcoes.silencioso) avisar('Não deu pra atualizar a Agenda agora.', true);
    }
    for (const s of SUBS_DO_GRUPO[grupo]) this.situacao[s] = fim;
    this.render();
  }

  // ---------- Rascunhos e foco (a recarga por evento não apaga o que se digita) ----------

  campo(chave, seletor, attrs = {}, filhos = null) {
    const el = h(seletor, { ...attrs, 'data-rascunho': chave }, filhos);
    if (this.rascunhos.has(chave)) el.value = this.rascunhos.get(chave);
    const guardar = () => this.rascunhos.set(chave, el.value);
    el.addEventListener('input', guardar);
    el.addEventListener('change', guardar);
    return el;
  }

  esquecer(prefixo) {
    for (const k of [...this.rascunhos.keys()]) if (k.startsWith(prefixo)) this.rascunhos.delete(k);
  }

  /** C-F6: elemento de escrita (botão de ação, formulário) só aparece para quem escreve na área. */
  so(el) {
    return podeEscrever() ? el : null;
  }

  /**
   * R2 B-10 (C-F6): ação que o backend só aceita de administrador (editar rotina, webhook
   * da rotina, Webhooks & Eventos) nem aparece para quem não é.
   */
  soAdmin(el) {
    return podeMudarEmpresa() ? this.so(el) : null;
  }

  formularioAdmin(rotulo, campos, aoEnviar) {
    return podeMudarEmpresa() ? this.formulario(rotulo, campos, aoEnviar) : null;
  }

  formulario(rotulo, campos, aoEnviar) {
    if (!podeEscrever()) return null; // C-F6: `somente_leitura` não cria nem edita nada na Agenda
    const form = h('form.orq-form-linha', { 'aria-label': rotulo }, campos);
    const bt = form.querySelector('button[type="submit"]');
    if (bt && this.enviando.has(rotulo)) bt.disabled = true;
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (this.enviando.has(rotulo)) return;
      const marca = this._marca();
      this.enviando.add(rotulo);
      if (bt) bt.disabled = true;
      try {
        await aoEnviar(marca);
      } catch (err) {
        avisar(mensagemAmigavel(err), true);
      } finally {
        this.enviando.delete(rotulo);
        for (const b of this.corpo.querySelectorAll('form button[type="submit"]')) {
          const f = b.closest('form');
          if (f && f.getAttribute('aria-label') === rotulo) b.disabled = false;
        }
      }
    });
    return form;
  }

  _capturarFoco() {
    const a = typeof document !== 'undefined' ? document.activeElement : null;
    if (!a || !this.corpo.contains(a) || typeof a.getAttribute !== 'function') return null;
    const chave = a.getAttribute('data-rascunho');
    if (!chave) return null;
    let sel = null;
    try {
      if (typeof a.selectionStart === 'number') sel = [a.selectionStart, a.selectionEnd];
    } catch { /* campo sem seleção */ }
    return { chave, sel };
  }

  _restaurarFoco(foco) {
    if (!foco) return;
    const el = [...this.corpo.querySelectorAll('[data-rascunho]')].find((x) => x.getAttribute('data-rascunho') === foco.chave);
    if (!el) return;
    try {
      el.focus({ preventScroll: true });
    } catch {
      el.focus();
    }
    if (foco.sel) {
      try {
        el.setSelectionRange(foco.sel[0], foco.sel[1]);
      } catch { /* tipo sem seleção */ }
    }
  }

  /** Ação de botão: espera, avisa e recarrega a sub-vista (silenciosa), com a área de origem. */
  acao(fn, ok) {
    return async () => {
      if (!podeEscrever()) return;
      const marca = this._marca();
      try {
        const r = await fn(marca);
        if (r === false || !this._marcaValida(marca)) return;
        if (ok) avisar(ok);
        await this.carregarSubvista(this.subvista, true, { silencioso: true });
      } catch (err) {
        avisar(mensagemAmigavel(err), true);
      }
    };
  }

  estadoLista(st, rota, montar) {
    if (st === 'carregando') return esqueleto(2);
    if (st === 'indisponivel') return h('div.nota', `${rota} aguardando integração neste servidor.`);
    if (st === 'erro') return this.notaErro();
    return montar();
  }

  notaErro(texto = 'Não deu pra carregar agora.') {
    return h('div.nota', { role: 'alert' },
      `${texto} `,
      botao('Tentar de novo', { classe: 'fantasma pequeno' }, () => this.carregarSubvista(this.subvista, true)),
    );
  }

  /** Segredo exibido uma única vez, só na sub-vista em que nasceu. */
  mostrarSegredo(marca, s) {
    if (!this._marcaValida(marca)) {
      avisar('A área mudou antes de mostrar o segredo: gere outro (Rotacionar).', true);
      return;
    }
    this.segredoUnico = { ...s, subvista: marca.subvista || this.subvista };
  }

  renderSegredoUnico() {
    const s = this.segredoUnico;
    if (!s || s.subvista !== this.subvista) return null;
    return h('div.cartao.orq-card', { role: 'status', 'data-segredo-unico': '1' },
      h('div.orq-card-cab',
        h('strong', txt(s.titulo, 'Segredo gerado')),
        h('span.selo.vez', 'exibido 1x'),
      ),
      h('p.apoio', 'Guarde agora: depois de fechar este aviso, só a dica do segredo aparece de novo.'),
      h('div.cru', h('div.cru-cab', 'Segredo'), h('pre', txt(s.valor))),
      s.url ? h('div.cru', h('div.cru-cab', s.urlSecreta ? 'URL (leva o segredo: não publique)' : 'URL do webhook'), h('pre', txt(s.url))) : null,
      s.nota ? h('p.apoio', txt(s.nota)) : null,
      h('div.acoes',
        botao('Copiar segredo', { classe: 'primario pequeno' }, () => copiarTexto(s.valor, 'Segredo copiado.')),
        s.url ? botao('Copiar URL', { classe: 'pequeno' }, () => copiarTexto(s.url, 'URL copiada.')) : null,
        botao('Fechar aviso', { classe: 'fantasma pequeno' }, () => {
          this.segredoUnico = null;
          this.render();
        }),
      ),
    );
  }

  // ---------- Tarefas ----------

  _cartaoTarefa(t) {
    const dono = txt(ler(t, 'owner', 'responsavel', 'agente')).replace(/^@/, '');
    const quando = rotuloTempo(ler(t, 'atualizada', 'atualizado_em', 'criada'));
    const gastoTxt = textoGastoCurto(t.gasto);
    const temGasto = Boolean(gastoTxt);
    const btGasto = h(`button.gasto-chip.gasto-chip-bt.mono.num${temGasto ? '' : '.gasto-chip-vazio'}`, {
      type: 'button',
      'data-tarefa-gasto-bt': txt(t.id),
      title: temGasto ? `${dicaGasto(t.gasto)} — ver detalhamento` : 'Sem gasto registrado — ver detalhamento',
      'aria-label': `Gasto da tarefa ${txt(ler(t, 'titulo', 'nome', 'id'))}: ${temGasto ? gastoTxt : '0 tokens, US$ 0,00'}`,
    }, temGasto ? gastoTxt : '0 tok · US$ 0,00');
    btGasto.addEventListener('click', () => this.abrirDialogoGastoTarefa(t));
    return h('article.cartao.orq-card', { 'data-tarefa-id': txt(t.id) },
      h('div.orq-card-cab',
        h('strong', textoSeguro(ler(t, 'titulo', 'nome', 'id'))),
        selo(ler(t, 'status', 'situacao'), 'fila'),
      ),
      h('div.orq-card-meta',
        dono ? h('span', `@${dono}`) : null,
        t.onde ? h('span.mono', txt(t.onde)) : null,
        quando ? h('span', quando) : null,
        btGasto,
      ),
    );
  }

  async abrirDialogoGastoTarefa(t) {
    const id = txt(t && t.id);
    if (!id) return;
    const marca = this._marca();
    let dados = null;
    try {
      const r = await api.orqTarefaGasto(id, marca.area, sinalAreaAtual());
      if (!this._marcaValida(marca)) return;
      dados = r && r.dados ? r.dados : null;
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!this._marcaValida(marca)) return;
      if (t.gasto) {
        dados = { tarefa_id: id, titulo: txt(ler(t, 'titulo', 'nome', 'id')), resumo: t.gasto, por_sessao: [], por_modelo: [] };
      } else {
        avisar(mensagemAmigavel(e), true);
        return;
      }
    }
    const res = (dados && dados.resumo) || t.gasto || {};
    return abrirDialogoGastoTarefaModal({
      tarefaId: id,
      titulo: txt(dados && dados.titulo) || txt(ler(t, 'titulo', 'nome', 'id')),
      resumo: res,
      porSessao: dados && Array.isArray(dados.por_sessao) ? dados.por_sessao : [],
      porModelo: dados && Array.isArray(dados.por_modelo) ? dados.por_modelo : [],
    });
  }

  renderTarefas() {
    const itens = listaDe(this.dados.tarefas, 'tarefas');
    const concluidas = listaDe(this.dados.tarefas, 'concluidas');
    const resumo = this.dados.tarefas && this.dados.tarefas.gasto_resumo;
    const totResumo = resumo && gastoEfetivo(resumo.total);
    const semTarefas = totResumo ? pctSemanaDe(resumo.total, resumo.semanal_20x || resumo.total.semanal_20x) : '';
    const barraGasto = totResumo ? h('span.gasto-resumo-barra.gasto-chip.n3b-gasto-pill.mono.num', {
      'aria-label': 'Resumo de gasto das tarefas',
      title: `${milhar(Number(resumo.tarefas_com_gasto) || 0)} com consumo · ${milhar(Number(resumo.sessoes) || 0)} sessões · ${dicaGasto(totResumo)}`,
    },
      `${tokensCurto(Number(totResumo.tokens_total) || 0)} tok · `,
      totResumo.origem_custo === 'indisponivel'
        ? 'sem preço'
        : dolar(Number(totResumo.custo_usd), { aproximado: custoAproximado(totResumo.origem_custo) }) || 'US$ 0,00',
      semTarefas ? ' · ' : null,
      semTarefas ? h('span', { 'data-semana-20x': '1' }, `${semTarefas} da semana (20x)`) : null,
    ) : null;

    const inpTit = this.campo('tarefa.titulo', 'input.campo', { type: 'text', placeholder: 'Nova tarefa…', title: 'Título da nova tarefa nesta área', 'aria-label': 'Título da nova tarefa', autocomplete: 'off', maxlength: '200' });
    const inpObj = this.campo('tarefa.objetivo', 'input.campo', { type: 'text', placeholder: 'Objetivo (opc.)', title: 'Objetivo da tarefa (vazio: usa o título)', 'aria-label': 'Objetivo da nova tarefa', autocomplete: 'off', maxlength: '2000' });
    const objVisivel = Boolean(this.objTarefaAberto || String(inpObj.value || '').trim());
    inpObj.hidden = !objVisivel;
    const btObj = botao(objVisivel ? '− Objetivo' : '+ Objetivo', { classe: 'fantasma pequeno', 'data-acao': 'toggle-objetivo', 'aria-expanded': objVisivel ? 'true' : 'false' }, () => {
      this.objTarefaAberto = !this.objTarefaAberto;
      inpObj.hidden = !this.objTarefaAberto;
      btObj.textContent = this.objTarefaAberto ? '− Objetivo' : '+ Objetivo';
      btObj.setAttribute('aria-expanded', this.objTarefaAberto ? 'true' : 'false');
      if (this.objTarefaAberto && typeof inpObj.focus === 'function') inpObj.focus();
    });
    const form = this.formulario('Criar tarefa', [inpTit, btObj, inpObj, barraGasto, botao('Criar tarefa', { classe: 'primario pequeno', tipo: 'submit' })], async (marca) => {
      const titulo = String(inpTit.value || '').trim();
      if (!titulo) return;
      // A-4 / C-F4: a tarefa nasce na área do clique (post_tarefas lê `area` do corpo).
      await api.orqCriarTarefa({ titulo, objetivo: String(inpObj.value || '').trim() || titulo, fazer: false, area: marca.area });
      if (!this._marcaValida(marca)) return;
      this.objTarefaAberto = false;
      this.esquecer('tarefa.');
      avisar('Tarefa criada.');
      await this.carregarSubvista('tarefas', true, { silencioso: true });
    });

    // W-48: o formulário de título segue o primeiro form/input; a barra N3-B vem depois.
    garantirCss('agenda');
    const lista = this.estadoLista(this.situacao.tarefas, 'Fila de tarefas (/api/orq/tarefas)', () => {
      // A lista já traz o bloco "Mudanças pedidas na fila"; sem tarefa nenhuma e no quadro ele vem na
      // frente (criar a primeira tarefa da área pode falhar, e a recusa tem de aparecer).
      const comMudancas = (no) => { const m = N3.blocoMudancas(this); return m ? h('div.lista', m, no) : no; };
      if (!itens.length && !concluidas.length) {
        return comMudancas(estadoVazio('tar-vazio', 'Nenhuma tarefa aberta', 'Crie uma tarefa acima ou acompanhe o que os funcionários abrirem.'));
      }
      return N3.ui(this).modo === 'kanban' ? comMudancas(N3.kanban(this, itens, concluidas)) : N3.listaTarefas(this, itens, concluidas);
    });
    const ok = this.situacao.tarefas === 'ok' || this.situacao.tarefas === 'atualizando';
    return h('div.lista', ok ? N3.precisaDeTi(this, itens) : null, form, ok ? N3.barraTarefas(this, [...itens, ...concluidas]) : null, lista);
  }

  // ---------- Agendados ----------

  renderAgendados() {
    const itens = listaDe(this.dados.agendados, 'agendados');
    const inpQuando = this.campo('agendado.quando', 'input.campo', { type: 'datetime-local', min: agoraNoCampo(), 'aria-label': 'Data e hora do agendamento' });
    const inpTexto = this.campo('agendado.texto', 'input.campo', { type: 'text', placeholder: 'Pedido agendado…', 'aria-label': 'Texto do agendamento', autocomplete: 'off', maxlength: '4000' });
    const selRep = this.campo('agendado.repetir', 'select.campo', { 'aria-label': 'Repetição do agendamento' }, REPETICOES.map(([v, rot]) => h('option', { value: v }, rot)));
    const form = this.formulario('Novo agendamento', [inpQuando, inpTexto, selRep, botao('Agendar', { classe: 'primario pequeno', tipo: 'submit' })], async (marca) => {
      const texto = inpTexto.value.trim();
      if (!texto) return;
      const quando = paraMs(inpQuando.value);
      if (!Number.isFinite(quando) || quando <= Date.now()) {
        avisar('Escolha uma data e hora no futuro.', true);
        return;
      }
      await api.orqCriarAgendado({ texto, quando, repetir: Number(selRep.value) || 0, area_trabalho: marca.area });
      if (!this._marcaValida(marca)) return;
      this.esquecer('agendado.');
      avisar('Agendamento criado.');
      await this.carregarSubvista('agendados', true, { silencioso: true });
    });

    const lista = this.estadoLista(this.situacao.agendados, 'Agendamentos (/api/orq/agendados)', () => {
      if (!itens.length) {
        return estadoVazio(
          'ag-vazio',
          'Nenhum agendamento ativo',
          'Disparos programados de conversas aparecem aqui.',
          !ehSoApps() ? botao('Explorar ideias prontas', { classe: 'fantasma pequeno', icone: 'ideias', 'data-acao': 'agenda-explorar-ideias' }, () => emitir('navegar', { vista: 'ideias' })) : null,
        );
      }
      const pag = N3.paginarLista(this, 'agendados', itens, {
        porPagina: N3.POR_PAGINA_AGENDADOS,
        rotulo: 'agendamentos',
      });
      return h('div.lista', pag.fatia.map((a) => {
        const est = txt(ler(a, 'estado', 'situacao'), a.ligada === false ? 'pausada' : 'agendado');
        const q = ler(a, 'quando', 'proxima_em');
        const rotQuando = Number.isFinite(paraMs(q)) ? rotuloTempo(q) : txt(q);
        const repete = rotuloIntervalo(a.repetir);
        const finalizado = est === 'mandado' || est === 'cancelado';
        return N3.enriquecerAgendado(this, a, h('article.cartao.orq-card', { 'data-agendado-id': txt(a.id) },
          h('div.orq-card-cab',
            h('strong', textoSeguro(ler(a, 'texto', 'titulo', 'nome'))),
            selo(est),
          ),
          h('div.orq-card-meta',
            a.evento ? h('span.mono', `quando acontecer: ${txt(a.evento)}`) : rotQuando ? h('span', `quando: ${rotQuando}`) : null,
            repete ? h('span', repete) : null,
            a.dias_semana ? h('span.mono', txt(a.dias_semana)) : null,
            Number(a.vezes) > 0 ? h('span', `${txt(a.vezes)}× enviado`) : null,
            a.de_agente ? h('span', 'deixado por agente') : null,
          ),
          finalizado ? null : h('div.acoes',
            this.so(botao('Mandar agora', { classe: 'pequeno' }, this.acao(() => agendaApi.mandarAgendadoAgora(a.id), 'Agendamento disparado agora.'))),
            this.so(botao('Cancelar', { classe: 'perigo pequeno' }, this.acao(async () => {
              const ok = await confirmar({ titulo: 'Cancelar agendamento?', texto: txt(ler(a, 'texto', 'titulo')), rotuloOk: 'Cancelar', perigo: true });
              if (!ok) return false;
              try {
                await agendaApi.cancelarAgendado(a.id);
              } catch (e) {
                if (!ehIndisponivel(e)) throw e;
                await api.orqApagarAgendado(a.id);
              }
              return true;
            }, 'Agendamento cancelado.'))),
          ),
        ));
      }), pag.barra);
    });
    return h('div.lista', N3.introAgendados(), form, lista, this.situacao.agendados === 'ok' ? N3.disparosRecentes(this) : null);
  }

  // ---------- Rotinas e Scripts ----------

  formEditarRotina(r) {
    const k = `rotina.${txt(r.id)}.`;
    const inpCron = this.campo(`${k}cron`, 'input.campo', { type: 'text', value: txt(ler(r, 'cron', 'quando')), placeholder: 'Cron (5 campos)', title: 'Cron de 5 campos, no fuso da rotina', 'aria-label': 'Cron da rotina', autocomplete: 'off' });
    const inpGat = this.campo(`${k}gatilho`, 'input.campo', { type: 'text', value: txt(r.gatilho_evento), placeholder: 'Evento (opc.)', title: 'Evento que também dispara a rotina (vazio: só o horário)', 'aria-label': 'Evento gatilho', autocomplete: 'off' });
    return this.formularioAdmin(`Editar rotina ${txt(r.id)}`, [
      inpCron,
      inpGat,
      botao('Salvar', { classe: 'primario pequeno', tipo: 'submit' }),
      botao('Fechar', { classe: 'fantasma pequeno' }, () => {
        this.rotinaEditando = null;
        this.esquecer(k);
        this.render();
      }),
    ], async (marca) => {
      const corpo = { cron: inpCron.value.trim(), gatilho_evento: inpGat.value.trim() };
      if (Number.isFinite(Number(r.atualizado_em)) && r.atualizado_em != null) corpo.esperado_atualizado_em = Number(r.atualizado_em);
      if (typeof r.hash_revisao === 'string' && r.hash_revisao) corpo.hash_revisao = r.hash_revisao;
      const { dados } = await agendaApi.atualizarRotina(r.id, corpo);
      if (!this._marcaValida(marca)) return;
      this.rotinaEditando = null;
      this.esquecer(k);
      const pend = dados && Array.isArray(dados.pendencias) ? dados.pendencias.filter(Boolean) : [];
      avisar(pend.length ? `Rotina atualizada. Pendências: ${pend.join(' · ')}` : 'Rotina atualizada.');
      await this.carregarSubvista(this.subvista, true, { silencioso: true });
    });
  }

  renderExecucoes(execs, rotinaId = '') {
    if (!execs.length) return h('p.apoio', 'Nenhuma execução registrada ainda.');
    const pag = N3.paginarLista(this, `execucoes-${txt(rotinaId, 'geral')}`, execs, {
      porPagina: N3.POR_PAGINA_EXECUCOES,
      rotulo: 'execuções da rotina',
    });
    const ul = h('ul.orq-mini-lista', { 'aria-label': 'Execuções da rotina' }, pag.fatia.map((ex) => {
      const inicio = rotuloTempo(ler(ex, 'inicio', 'iniciado_em', 'criado_em'));
      const dur = Number(ex.duracao_ms);
      const linha = ultimaLinha(ler(ex, 'cauda_log', 'resumo'));
      return h('li', { 'data-execucao-estado': txt(ler(ex, 'estado', 'status', 'situacao'), 'desconhecido') },
        selo(ler(ex, 'estado', 'status', 'situacao'), 'desconhecido'),
        inicio ? h('span.apoio', inicio) : null,
        Number.isFinite(dur) && dur >= 0 ? h('span.apoio', `${(dur / 1000).toFixed(1)} s`) : null,
        ex.codigo != null ? h('span.mono.apoio', `código ${txt(ex.codigo)}`) : null,
        ler(ex, 'gatilho', 'origem') ? h('span.apoio', txt(ler(ex, 'gatilho', 'origem'))) : null,
        linha ? h('span.mono', linha) : null,
      );
    }));
    return pag.barra ? h('div.lista', ul, pag.barra) : ul;
  }

  renderRotinasOuScripts(ehScript) {
    const st = this.situacao[ehScript ? 'scripts' : 'rotinas'];
    if (st === 'carregando') return esqueleto(2);
    if (st === 'indisponivel') return h('div.nota', 'Rotinas do sistema operacional (/api/orq/rotinas-so) aguardando integração neste servidor.');
    if (st === 'erro') return this.notaErro();
    const tipoFiltroC6 = ehScript ? 'script' : 'rotina_agente';
    const secaoC6 = N3.secaoNucleoC6(this, { tipoFiltro: tipoFiltroC6 });
    const temItensC6 = N3.unificarItensC6(this.dados.c6Scripts, this.dados.c6Rotinas).some((it) => it.tipo === tipoFiltroC6);
    const todas = listaDe(this.dados.rotinas, 'rotinas');
    const itens = todas.filter((r) => ehRotinaScript(r) === ehScript);

    if (!itens.length) {
      return h('div.lista',
        this.renderSegredoUnico(),
        secaoC6,
        this.stChave.rotinas === 'erro'
          ? this.notaErro('Rotinas legadas (/api/orq/rotinas-so) não carregaram agora.')
          : temItensC6
            ? null
            : estadoVazio(
              ehScript ? 'scripts-vazio' : 'rotinas-vazio',
              ehScript ? 'Nenhum script agendado' : 'Nenhuma rotina ativa',
              ehScript
                ? 'Scripts determinísticos (modo: script) cadastrados nesta área aparecem aqui.'
                : 'Rotinas recorrentes executadas por agentes aparecem aqui com status, webhook e execuções.',
              !ehScript && !ehSoApps()
                ? botao('Explorar ideias prontas', { classe: 'fantasma pequeno', icone: 'ideias', 'data-acao': 'agenda-explorar-ideias' }, () => emitir('navegar', { vista: 'ideias' }))
                : null,
            ),
      );
    }

    const cartao = (r) => N3.enriquecerRotina(this, r, montarCartao(r), ehScript);
    const montarCartao = (r) => {
        const sit = situacaoRotina(r);
        const ligada = r.ligada !== false && r.situacao !== 'pausada';
        const pendente = sit === 'pendente';
        const webhook = r.tem_webhook === true || r.webhook_ativo === true;
        const execs = this.execucoesPorRotina.get(r.id);
        const editando = this.rotinaEditando === r.id;
        const cron = txt(ler(r, 'cron', 'quando'));
        const dono = txt(ler(r, 'funcionario_slug', 'agente')).replace(/^@/, '');
        const pend = Array.isArray(r.pendencias) ? r.pendencias.filter(Boolean) : [];
        const resumo = ler(r, 'ultimo_resumo', 'resumo', 'descricao');
        const ultEstado = txt(r.ultimo_estado);
        const hashCas = () => {
          const c = {};
          if (typeof r.hash_revisao === 'string' && r.hash_revisao) c.hash_revisao = r.hash_revisao;
          if (r.atualizado_em != null && Number.isFinite(Number(r.atualizado_em))) c.esperado_atualizado_em = Number(r.atualizado_em);
          return c;
        };

        return h('article.cartao.orq-card', { 'data-rotina-id': txt(r.id) },
          h('div.orq-card-cab',
            h('strong', textoSeguro(ler(r, 'nome', 'slug', 'id'))),
            r.modo ? h('span.selo', txt(r.modo)) : null,
            webhook ? h('span.selo.marca', 'webhook') : null,
            ultEstado && ultEstado !== sit ? selo(ultEstado) : null,
            selo(sit),
          ),
          h('div.orq-card-meta',
            cron ? h('span.mono', cron) : null,
            r.legenda_cron ? h('span', txt(r.legenda_cron)) : null,
            r.gatilho_evento ? h('span.mono', `evento: ${txt(r.gatilho_evento)}`) : null,
            dono ? h('span', `@${dono}`) : null,
            r.proxima_em != null && rotuloTempo(r.proxima_em) ? h('span', `próxima ${rotuloTempo(r.proxima_em)}`) : null,
            r.rodando_desde ? h('span', `rodando desde ${rotuloTempo(r.rodando_desde)}`) : null,
            Number(r.falhas_seguidas) > 0 ? h('span', `${txt(r.falhas_seguidas)} falha(s) seguida(s)`) : null,
            Number(r.total_execucoes) > 0 ? h('span', `${txt(r.total_execucoes)} execuções`) : null,
          ),
          resumo ? h('p.orq-card-texto', textoSeguro(resumo)) : null,
          pend.length ? h('p.apoio', `Pendências: ${pend.join(' · ')}`) : null,
          h('div.acoes',
            pendente ? null : this.so(botao(ligada ? 'Pausar' : 'Ligar', { classe: 'pequeno' }, this.acao(() => agendaApi.alternarRotina(r.id, !ligada), ligada ? 'Rotina pausada.' : 'Rotina ligada.'))),
            pendente ? null : this.so(botao('Rodar agora', { classe: 'pequeno' }, this.acao(() => agendaApi.rodarRotina(r.id), 'Execução disparada.'))),
            botao(execs ? 'Ocultar execuções' : 'Execuções', { classe: 'fantasma pequeno', 'aria-expanded': execs ? 'true' : 'false' }, async () => {
              if (execs) {
                this.execucoesPorRotina.delete(r.id);
                delete N3.ui(this).paginas[`execucoes-${txt(r.id, 'geral')}`];
                this.render();
                return;
              }
              const marca = this._marca();
              try {
                const { dados } = await agendaApi.execucoesRotina(r.id, sinalAreaAtual());
                if (!this._marcaValida(marca)) return;
                this.execucoesPorRotina.set(r.id, listaDe(dados, 'execucoes'));
                this.render();
              } catch (err) {
                if (!(err && err.name === 'AbortError')) avisar(mensagemAmigavel(err), true);
              }
            }),
            this.soAdmin(botao(editando ? 'Fechar edição' : 'Editar', { classe: 'fantasma pequeno' }, () => {
              this.rotinaEditando = editando ? null : r.id;
              this.render();
            })),
            webhook
              ? this.soAdmin(botao('Desligar webhook', { classe: 'perigo pequeno' }, this.acao(async () => {
                const ok = await confirmar({ titulo: 'Desligar webhook da rotina?', texto: txt(ler(r, 'nome', 'slug')), rotuloOk: 'Desligar', perigo: true });
                if (!ok) return false;
                await agendaApi.apagarWebhookRotina(r.id);
                return true;
              }, 'Webhook removido.')))
              : this.soAdmin(botao('Gerar webhook', { classe: 'fantasma pequeno' }, this.acao(async (marca) => {
                const { dados } = await agendaApi.criarWebhookRotina(r.id);
                const base = txt(dados && dados.base_url_publica);
                this.mostrarSegredo(marca, {
                  titulo: `Webhook da rotina ${txt(ler(r, 'nome', 'slug', 'id'))}`,
                  valor: txt(ler(dados, 'token', 'segredo')),
                  url: juntarUrl(base, dados && dados.url_relativa),
                  nota: base ? 'Envie o token no cabeçalho Authorization: Bearer.' : 'O servidor não informou o endereço público: a URL acima é relativa.',
                });
                return true;
              }, 'Webhook criado.'))),
            pendente ? this.so(botao('Aprovar', { classe: 'primario pequeno' }, this.acao(() => api.orqAprovarRotinaSo(r.id, { ligar: true, ...hashCas() }), 'Rotina aprovada.'))) : null,
            pendente && r.pode_recusar !== false ? this.so(botao('Recusar', { classe: 'perigo pequeno' }, this.acao(() => api.orqRecusarRotinaSo(r.id, hashCas()), 'Rotina recusada.'))) : null,
          ),
          editando ? this.formEditarRotina(r) : null,
          execs ? this.renderExecucoes(execs, r.id) : null,
        );
    };
    let corpoLista;
    if (ehScript) {
      const pagScripts = N3.paginarLista(this, 'scripts', itens, {
        porPagina: N3.POR_PAGINA_ROTINAS,
        rotulo: 'scripts',
      });
      corpoLista = [h('div.lista', pagScripts.fatia.map(cartao), pagScripts.barra)];
    } else {
      corpoLista = N3.agruparRotinas(itens, cartao, this);
    }
    return h('div.lista',
      this.renderSegredoUnico(),
      secaoC6,
      ehScript ? N3.resumoScripts(itens) : null,
      ...corpoLista,
    );
  }

  // ---------- Webhooks & Eventos ----------

  secaoGatilho(rotulo, titulo, chave, conteudo) {
    const st = this.stChave[chave];
    let corpo = conteudo;
    if (st === 'indisponivel') corpo = h('p.apoio', 'Rota ainda não ligada neste servidor.');
    else if (st === 'erro' && this.dados[chave] == null) corpo = this.notaErro('Esta parte não carregou.');
    return h('section.cartao.orq-card', { 'aria-label': rotulo }, titulo, corpo);
  }

  renderSimulacao(res) {
    const r = res && typeof res === 'object' && res.resultado && typeof res.resultado === 'object' ? res.resultado : res;
    if (!r || typeof r !== 'object') return null;
    const alvos = Array.isArray(r.alvos) ? r.alvos : [];
    const casam = alvos.filter((a) => a && a.casa).length;
    const real = r.dry_run === false;
    return h('div.lista', { 'data-simulacao': real ? 'real' : 'dry-run' },
      h('p.apoio', `${real ? 'Disparado de verdade' : 'Simulação (dry-run)'} · ${txt(r.evento)} · ${casam} de ${alvos.length} alvo(s) casam · ${txt(r.disparos, '0')} disparo(s)`),
      alvos.length
        ? h('ul.orq-mini-lista', alvos.map((a) => h('li',
          a.casa ? h('span.selo.ok', 'casa') : h('span.selo', 'não casa'),
          h('strong', textoSeguro(ler(a, 'nome', 'id'))),
          h('span.mono.apoio', `${txt(a.tipo)} · ${txt(a.padrao)}`),
          a.motivo ? h('span.apoio', txt(a.motivo)) : null,
        )))
        : h('p.apoio', 'Nenhuma rotina ou regra escuta esse evento.'),
    );
  }

  renderGatilhos() {
    const stG = this.situacao.gatilhos;
    if (stG === 'carregando') return esqueleto(3);
    if (stG === 'indisponivel') {
      return h('div.em-breve.cartao',
        h('span.selo.marca', 'Webhooks & Eventos'),
        h('h2', 'Gatilhos desligados neste servidor'),
        h('p', 'Webhooks, eventos e regras de gatilho dependem do domínio do núcleo, que está desligado neste servidor. Quem administra liga na configuração do serviço.'),
      );
    }
    if (stG === 'erro') return this.notaErro();

    const dF = this.dados.fontes;
    const basePublica = dF && typeof dF.base_url_publica === 'string' ? dF.base_url_publica : '';
    const fontes = listaDe(dF, 'fontes').map(normalizarFonte);
    const nomeFonte = new Map(fontes.map((f) => [String(f.id), f.nome]));
    const entregas = listaDe(this.dados.entregas, 'entregas');
    const dE = this.dados.eventos && typeof this.dados.eventos === 'object' ? this.dados.eventos : {};
    const eventos = Array.isArray(dE.eventos) ? dE.eventos : Array.isArray(dE.recentes) ? dE.recentes : listaDe(this.dados.eventos, 'eventos');
    const catalogo = (Array.isArray(dE.catalogo) ? dE.catalogo : []).map((c) => txt(typeof c === 'string' ? c : c && c.nome)).filter(Boolean);
    const chaves = listaDe(this.dados.chaves, 'chaves');
    const regras = listaDe(this.dados.regras, 'regras');

    // Nova fonte de webhook
    const fNome = this.campo('fonte.nome', 'input.campo', { type: 'text', placeholder: 'Nome da fonte', title: 'Nome da fonte (ex.: Stripe Produção)', 'aria-label': 'Nome da fonte webhook', autocomplete: 'off', maxlength: '80' });
    const fSlug = this.campo('fonte.slug', 'input.campo', { type: 'text', placeholder: 'slug (opcional)', title: 'Minúsculas, números, hífen ou _, 2 a 40 (vazio: sai do nome)', 'aria-label': 'Slug da fonte webhook', autocomplete: 'off', maxlength: '40' });
    const fModo = this.campo('fonte.modo', 'select.campo', { 'aria-label': 'Autenticação da fonte' }, MODOS_AUTH_FONTE.map(([v, rot]) => h('option', { value: v }, rot)));
    const fCab = this.campo('fonte.cabecalho', 'input.campo', { type: 'text', placeholder: 'Cabeçalho (opc.)', title: 'Cabeçalho onde chega o segredo (opcional)', 'aria-label': 'Cabeçalho do segredo da fonte', autocomplete: 'off', maxlength: '64' });
    const formFonte = this.formularioAdmin('Criar fonte de webhook', [fNome, fSlug, fModo, fCab, botao('Criar fonte', { classe: 'primario pequeno', tipo: 'submit' })], async (marca) => {
      const nome = fNome.value.trim();
      if (!nome) return;
      const slug = fSlug.value.trim() || slugDeNome(nome);
      if (!slugFonteValido(slug)) {
        avisar('Slug inválido: minúsculas, números, hífen ou _, de 2 a 40, começando por letra ou número.', true);
        return;
      }
      const corpo = { slug, nome, modo_auth: fModo.value || MODOS_AUTH_FONTE[0][0] };
      if (fCab.value.trim()) corpo.header_nome = fCab.value.trim();
      const { dados } = await agendaApi.criarFonte(corpo);
      if (!this._marcaValida(marca)) return;
      this.esquecer('fonte.');
      const f = normalizarFonte((dados && dados.fonte) || { slug, nome, modo_auth: corpo.modo_auth });
      const segredo = txt(dados && dados.segredo);
      const porCaminho = f.modo === 'path_token';
      if (segredo) {
        this.mostrarSegredo(marca, {
          titulo: `Segredo da fonte ${f.nome || slug}`,
          valor: segredo,
          url: juntarUrl(basePublica, porCaminho ? f.urlRelativa.replace('<token>', encodeURIComponent(segredo)) : f.urlRelativa),
          urlSecreta: porCaminho,
          nota: basePublica ? '' : 'O servidor não informou o endereço público: a URL acima é relativa.',
        });
      }
      avisar('Fonte de webhook criada.');
      await this.carregarSubvista('gatilhos', true, { silencioso: true });
    });

    // Nova regra fan-out (criar_tarefa | caixa | webhook_saida)
    const rNome = this.campo('regra.nome', 'input.campo', { type: 'text', placeholder: 'Nome da regra', 'aria-label': 'Nome da regra de gatilho', autocomplete: 'off', maxlength: '80' });
    const rEvento = this.campo('regra.evento', 'input.campo', { type: 'text', placeholder: 'Evento: subir.*', title: 'Evento ou padrão com * no fim (ex.: subir.*)', 'aria-label': 'Padrão de evento da regra', autocomplete: 'off', list: 'agenda-catalogo-eventos' });
    const rAcao = this.campo('regra.acao', 'select.campo', { 'aria-label': 'Tipo de ação da regra' }, ACOES_REGRA.map(([v, rot]) => h('option', { value: v }, rot)));
    const acaoAtual = () => ACOES_REGRA.find((a) => a[0] === rAcao.value) || ACOES_REGRA[0];
    const rValor = this.campo('regra.valor', 'input.campo', { type: 'text', placeholder: acaoAtual()[3], title: acaoAtual()[4], 'aria-label': 'Conteúdo da ação da regra', autocomplete: 'off' });
    rAcao.addEventListener('change', () => {
      rValor.placeholder = acaoAtual()[3];
      rValor.title = acaoAtual()[4];
    });
    const rExtra = this.campo('regra.extra', 'input.campo', { type: 'text', placeholder: 'JSON (opcional)', title: 'Campos extras da ação em JSON (ex.: {"onde": "pc"})', 'aria-label': 'Configuração JSON extra da ação', autocomplete: 'off' });
    const formRegra = this.formularioAdmin('Criar regra de gatilho', [rNome, rEvento, rAcao, rValor, rExtra, botao('Criar regra', { classe: 'primario pequeno', tipo: 'submit' })], async (marca) => {
      const nome = rNome.value.trim();
      const evento = rEvento.value.trim();
      if (!nome || !evento) {
        avisar('Preencha o nome e o evento da regra.', true);
        return;
      }
      const { config, erro } = montarAcaoConfig(rAcao.value, rValor.value, rExtra.value);
      if (erro) {
        avisar(erro, true);
        return;
      }
      await agendaApi.criarRegra({ nome, gatilho_evento: evento, acao_tipo: rAcao.value, acao_config: config, ativa: true });
      if (!this._marcaValida(marca)) return;
      this.esquecer('regra.');
      avisar('Regra de gatilho criada.');
      await this.carregarSubvista('gatilhos', true, { silencioso: true });
    });

    // Nova chave de API (externo.*)
    const cNome = this.campo('chave.nome', 'input.campo', { type: 'text', placeholder: 'Nome da chave', title: 'Nome da chave de API de eventos', 'aria-label': 'Nome da chave API', autocomplete: 'off', maxlength: '80' });
    const cPref = this.campo('chave.prefixos', 'input.campo', { type: 'text', placeholder: 'Prefixos (opc.)', title: 'Prefixos separados por vírgula (vazio: externo.*)', 'aria-label': 'Prefixos de evento permitidos', autocomplete: 'off' });
    const cTeto = this.campo('chave.teto', 'input.campo', { type: 'number', value: '60', min: '1', max: '10000', 'aria-label': 'Limite de eventos por hora' });
    const formChave = this.formularioAdmin('Criar chave de API de eventos', [cNome, cPref, cTeto, botao('Gerar chave', { classe: 'primario pequeno', tipo: 'submit' })], async (marca) => {
      const nome = cNome.value.trim();
      if (!nome) return;
      const prefixos = cPref.value.split(',').map((x) => x.trim()).filter(Boolean);
      const corpo = { nome, prefixos };
      const teto = Number(cTeto.value);
      if (Number.isFinite(teto) && teto > 0) corpo.teto_hora = Math.round(teto);
      const { dados } = await agendaApi.criarChaveEvento(corpo);
      if (!this._marcaValida(marca)) return;
      this.esquecer('chave.');
      const token = txt(dados && dados.token);
      if (token) {
        this.mostrarSegredo(marca, {
          titulo: `Token da chave ${txt(dados.chave && dados.chave.nome, nome)}`,
          valor: token,
          url: '',
          nota: 'Use em POST /api/orq/eventos/externo com o cabeçalho Authorization: Bearer.',
        });
      }
      avisar('Chave de evento gerada.');
      await this.carregarSubvista('gatilhos', true, { silencioso: true });
    });

    // Simulador
    const sEv = this.campo('sim.evento', 'input.campo', {
      type: 'text',
      placeholder: catalogo.length ? catalogo[0] : 'subir.entrega_pronta',
      title: 'Nome do evento a simular (a lista sugere os do catálogo)',
      'aria-label': 'Nome do evento a simular',
      autocomplete: 'off',
      list: 'agenda-catalogo-eventos',
    });
    const sDados = this.campo('sim.dados', 'textarea.campo.mono', { rows: '3', value: '{}', placeholder: '{}', title: 'Dados do evento em JSON', 'aria-label': 'Dados JSON do evento', autocomplete: 'off' });
    const sJsonStatus = h('span.apoio.n3b-json-status', { 'aria-live': 'polite' }, 'JSON válido');
    const checarJsonSim = () => {
      const v = sDados.value.trim();
      if (!v) { sJsonStatus.textContent = 'JSON vazio (usa {})'; sJsonStatus.classList.remove('erro'); return true; }
      try {
        JSON.parse(v);
        sJsonStatus.textContent = 'JSON válido';
        sJsonStatus.classList.remove('erro');
        return true;
      } catch {
        sJsonStatus.textContent = 'JSON inválido';
        sJsonStatus.classList.add('erro');
        return false;
      }
    };
    sDados.addEventListener('input', checarJsonSim);
    checarJsonSim();
    const sModo = this.campo('sim.modo', 'select.campo', { 'aria-label': 'Modo da simulação' }, [
      h('option', { value: '1' }, 'Simulação (dry-run)'),
      h('option', { value: '0' }, 'Disparar de verdade'),
    ]);
    const formSim = this.formularioAdmin('Simular evento no barramento', [sEv, sDados, sJsonStatus, sModo, botao('Simular', { classe: 'primario pequeno', tipo: 'submit' })], async (marca) => {
      const evento = sEv.value.trim();
      if (!evento) return;
      let dadosJson = {};
      if (sDados.value.trim()) {
        try {
          dadosJson = JSON.parse(sDados.value.trim());
        } catch {
          avisar('JSON de dados inválido.', true);
          return;
        }
      }
      const dryRun = sModo.value !== '0';
      if (!dryRun) {
        const ok = await confirmar({ titulo: 'Disparar o evento de verdade?', texto: `As rotinas e regras que escutam ${evento} vão rodar.`, rotuloOk: 'Disparar', perigo: true });
        if (!ok) return;
      }
      const { dados } = await agendaApi.simularEvento({ evento, dados: dadosJson, dry_run: dryRun });
      if (!this._marcaValida(marca)) return;
      this.ultimaSimulacao = dados;
      avisar(dryRun ? 'Simulação concluída (dry-run).' : 'Evento disparado.');
      if (dryRun) this.render();
      else await this.carregarSubvista('gatilhos', true, { silencioso: true });
    });

    garantirCss('agenda');
    const pagFontes = N3.paginarLista(this, 'gatilhos-fontes', fontes, { porPagina: N3.POR_PAGINA_GATILHOS, rotulo: 'fontes de webhook' });
    const listaFontes = fontes.length
      ? [h('ul.orq-mini-lista', pagFontes.fatia.map((f) => {
        const url = juntarUrl(basePublica, f.urlRelativa);
        return h('li.orq-card', { 'data-fonte-slug': f.slug },
          h('div.orq-card-cab',
            h('strong', textoSeguro(f.nome)),
            f.modo ? h('span.mono.apoio', f.modo) : null,
            f.dica ? h('span.mono.apoio', f.dica) : null,
            selo(f.ativa ? 'ativa' : 'pausada'),
          ),
          h('div.orq-card-meta',
            url ? h('span.mono', url) : null,
            f.evento ? h('span.mono', `evento: ${f.evento}`) : null,
            f.cabecalho ? h('span.mono', f.cabecalho) : null,
            f.teto != null ? h('span', `teto ${txt(f.teto)}/h`) : null,
            f.entregas != null ? h('span', `${txt(f.entregas)} entregas`) : null,
            f.ultimo != null && rotuloTempo(f.ultimo) ? h('span', `última ${rotuloTempo(f.ultimo)}`) : null,
          ),
          h('div.acoes',
            this.soAdmin(botao(f.ativa ? 'Pausar' : 'Ativar', { classe: 'pequeno' }, this.acao(() => agendaApi.atualizarFonte(f.id, { ativa: !f.ativa }), 'Fonte atualizada.'))),
            this.soAdmin(botao('Rotacionar segredo', { classe: 'fantasma pequeno' }, this.acao(async (marca) => {
              const ok = await confirmar({ titulo: 'Rotacionar segredo?', texto: `O segredo atual de ${f.nome} deixa de valer na hora.`, rotuloOk: 'Rotacionar' });
              if (!ok) return false;
              const { dados } = await agendaApi.rotacionarFonte(f.id);
              const segredo = txt(dados && dados.segredo);
              const porCaminho = f.modo === 'path_token';
              if (segredo) {
                this.mostrarSegredo(marca, {
                  titulo: `Novo segredo de ${f.nome}`,
                  valor: segredo,
                  url: juntarUrl(basePublica, porCaminho ? f.urlRelativa.replace('<token>', encodeURIComponent(segredo)) : f.urlRelativa),
                  urlSecreta: porCaminho,
                });
              }
              return true;
            }, 'Segredo rotacionado.'))),
            this.soAdmin(botao('Remover', { classe: 'perigo pequeno' }, this.acao(async () => {
              const ok = await confirmar({ titulo: 'Remover fonte de webhook?', texto: f.nome, rotuloOk: 'Remover', perigo: true });
              if (!ok) return false;
              await agendaApi.apagarFonte(f.id);
              return true;
            }, 'Fonte removida.'))),
          ),
        );
      })), pagFontes.barra]
      : h('p.apoio', 'Nenhuma fonte de webhook cadastrada.');

    const pagRegras = N3.paginarLista(this, 'gatilhos-regras', regras, { porPagina: N3.POR_PAGINA_GATILHOS, rotulo: 'regras de gatilho' });
    const listaRegras = regras.length
      ? [h('ul.orq-mini-lista', pagRegras.fatia.map((r) => {
        const ativa = r.ativa !== false;
        const cfg = r.acao_config && typeof r.acao_config === 'object' ? r.acao_config : {};
        const alvo = txt(ler(cfg, 'texto', 'titulo', 'url'));
        const teto = ler(r, 'teto_hora', 'limite_hora');
        return h('li.orq-card', { 'data-regra-id': txt(r.id) },
          h('div.orq-card-cab',
            h('strong', textoSeguro(ler(r, 'nome', 'id'))),
            h('span.mono.apoio', txt(ler(r, 'gatilho_evento', 'evento', 'padrao_evento'))),
            h('span.selo', txt(ler(r, 'acao_tipo', 'destino'), 'caixa')),
            r.aprovada === false ? selo('pendente') : null,
            selo(ativa ? 'ativa' : 'pausada'),
          ),
          h('div.orq-card-meta',
            alvo ? h('span', textoSeguro(alvo.length > 80 ? `${alvo.slice(0, 79)}…` : alvo)) : null,
            Number(r.espera_min) > 0 ? h('span', `espera ${txt(r.espera_min)} min`) : null,
            teto != null ? h('span', `teto ${txt(teto)}/h`) : null,
            Number(r.disparos_total) > 0 ? h('span', `${txt(r.disparos_total)} disparos`) : null,
            r.ultimo_em != null && rotuloTempo(r.ultimo_em) ? h('span', `último ${rotuloTempo(r.ultimo_em)}`) : null,
          ),
          h('div.acoes',
            this.soAdmin(botao(ativa ? 'Pausar' : 'Ativar', { classe: 'pequeno' }, this.acao(() => agendaApi.atualizarRegra(r.id, { ativa: !ativa }), 'Regra atualizada.'))),
            this.soAdmin(botao('Remover', { classe: 'perigo pequeno' }, this.acao(async () => {
              const ok = await confirmar({ titulo: 'Remover regra de gatilho?', texto: txt(ler(r, 'nome', 'id')), rotuloOk: 'Remover', perigo: true });
              if (!ok) return false;
              await agendaApi.apagarRegra(r.id);
              return true;
            }, 'Regra removida.'))),
          ),
        );
      })), pagRegras.barra]
      : h('p.apoio', 'Nenhuma regra de roteamento de evento configurada.');

    const pagChaves = N3.paginarLista(this, 'gatilhos-chaves', chaves, { porPagina: N3.POR_PAGINA_GATILHOS, rotulo: 'chaves API' });
    const listaChaves = chaves.length
      ? [h('ul.orq-mini-lista', pagChaves.fatia.map((c) => {
        const pref = Array.isArray(c.prefixos) ? c.prefixos : Array.isArray(c.prefixos_evento) ? c.prefixos_evento : [];
        const teto = ler(c, 'teto_hora', 'limite_hora');
        return h('li.orq-card', { 'data-chave-id': txt(c.id) },
          h('div.orq-card-cab',
            h('strong', textoSeguro(ler(c, 'nome', 'id'))),
            pref.length ? h('span.mono.apoio', pref.map((p) => txt(p)).join(', ')) : null,
            c.token_dica ? h('span.mono.apoio', txt(c.token_dica)) : null,
            c.ativa === false ? selo('revogada') : null,
          ),
          h('div.orq-card-meta',
            teto != null ? h('span', `teto ${txt(teto)}/h`) : null,
            c.ultimo_uso_em != null && rotuloTempo(c.ultimo_uso_em) ? h('span', `último uso ${rotuloTempo(c.ultimo_uso_em)}`) : h('span', 'nunca usada'),
          ),
          c.ativa === false ? null : h('div.acoes',
            this.soAdmin(botao('Revogar', { classe: 'perigo pequeno' }, this.acao(async () => {
              const ok = await confirmar({ titulo: 'Revogar chave de evento?', texto: txt(ler(c, 'nome', 'id')), rotuloOk: 'Revogar', perigo: true });
              if (!ok) return false;
              await agendaApi.apagarChaveEvento(c.id);
              return true;
            }, 'Chave revogada.'))),
          ),
        );
      })), pagChaves.barra]
      : h('p.apoio', 'Nenhuma chave API externa emitida.');

    const recentesTodos = [
      ...entregas.map((e) => ({ tipo: 'entrega', item: e })),
      ...eventos.map((ev) => ({ tipo: 'evento', item: ev })),
    ];
    const recentesItens = recentesTodos.filter((reg) => {
      if (this.filtroRecentes === 'entregas') return reg.tipo === 'entrega';
      if (this.filtroRecentes === 'eventos') return reg.tipo === 'evento';
      if (this.filtroRecentes === 'falhas') {
        if (reg.tipo !== 'entrega') return false;
        const st = Number(reg.item.status_http ?? reg.item.status);
        return (Number.isFinite(st) && st >= 400) || /erro|falh/.test(txt(reg.item.situacao).toLowerCase());
      }
      return true;
    });
    const pagRecentes = N3.paginarLista(this, 'gatilhos-recentes', recentesItens, {
      porPagina: N3.POR_PAGINA_GATILHOS,
      rotulo: 'entregas e eventos recentes',
      assinatura: this.filtroRecentes,
    });
    const recentes = pagRecentes.fatia.map((reg) => {
      if (reg.tipo === 'entrega') {
        const e = reg.item;
        const origem = e.fonte_id != null ? nomeFonte.get(String(e.fonte_id)) || `fonte ${txt(e.fonte_id)}`
          : e.rotina_id != null ? `rotina ${txt(e.rotina_id)}` : txt(ler(e, 'fonte', 'fonte_slug'), 'webhook');
        const quando = rotuloTempo(ler(e, 'em', 'recebido_em'));
        return h('li.orq-card', { 'data-entrega-id': txt(e.id) },
          h('div.orq-card-cab',
            h('span.mono', txt(ler(e, 'evento_nome', 'evento', 'tipo'), 'webhook')),
            h('span.apoio', `${txt(e.direcao) === 'saida' ? 'saída' : 'entrada'} · ${origem}`),
            selo(ler(e, 'status_http', 'status'), '—'),
            e.situacao ? selo(e.situacao) : null,
            quando ? h('span.apoio', quando) : null,
          ),
          e.id != null ? h('div.acoes', this.soAdmin(botao('Reenviar', { classe: 'fantasma pequeno' }, this.acao(async () => {
            const ok = await confirmar({ titulo: 'Reenviar esta entrega?', texto: 'O que ela aciona (rotina, regra ou destino) roda de novo.', rotuloOk: 'Reenviar' });
            if (!ok) return false;
            await agendaApi.reenviarEntrega(e.id);
            return true;
          }, 'Entrega reenviada.')))) : null,
        );
      }
      const ev = reg.item;
      const quando = rotuloTempo(ler(ev, 'em', 'criado_em'));
      return h('li', { 'data-evento-id': txt(ev.id) },
        h('span.mono', txt(ler(ev, 'nome', 'evento', 'tipo'), 'evento')),
        ev.origem ? h('span.apoio', txt(ev.origem)) : null,
        Number(ev.disparos) > 0 ? h('span.apoio', `${txt(ev.disparos)} disparo(s)`) : null,
        quando ? h('span.apoio', quando) : null,
      );
    });

    const abaAtiva = this.abaGatilho || 'fontes';
    const subAbasGatilho = h('div.sub-abas.n3b-gatilho-abas', { role: 'tablist', 'aria-label': 'Seções de Webhooks e Eventos' },
      [
        ['fontes', 'Fontes', fontes.length],
        ['regras', 'Regras', regras.length],
        ['chaves', 'Chaves', chaves.length],
        ['simulador', 'Simulador', null],
        ['recentes', 'Recentes', recentesTodos.length],
      ].map(([id, rot, n]) => {
        const bt = h('button.sub-aba.n3b-gatilho-tab', {
          type: 'button',
          role: 'tab',
          'data-gatilho-aba': id,
          'aria-selected': abaAtiva === id ? 'true' : 'false',
        }, rot, n !== null ? [' ', h('span.sub-cont', String(n))] : null);
        bt.addEventListener('click', () => {
          this.abaGatilho = id;
          this.render();
        });
        return bt;
      }),
    );
    const btToggleForm = (chave, rotulo) => this.soAdmin(botao(this.formGatilhoAberto[chave] ? 'Fechar formulário' : rotulo, {
      classe: this.formGatilhoAberto[chave] ? 'fantasma pequeno' : 'primario pequeno',
      'data-acao': `toggle-form-${chave}`,
      'aria-expanded': this.formGatilhoAberto[chave] ? 'true' : 'false',
    }, () => {
      this.formGatilhoAberto[chave] = !this.formGatilhoAberto[chave];
      this.render();
    }));
    const barraFiltroRec = h('div.acoes', { role: 'group', 'aria-label': 'Filtrar recentes' },
      [['todos', 'Todos'], ['entregas', 'Entregas'], ['eventos', 'Eventos'], ['falhas', 'Só falhas']].map(([id, rot]) => {
        const bt = h('button.chip', {
          type: 'button',
          'data-filtro-recentes': id,
          'aria-pressed': this.filtroRecentes === id ? 'true' : 'false',
        }, rot);
        bt.addEventListener('click', () => {
          this.filtroRecentes = id;
          this.render();
        });
        return bt;
      }),
    );

    let painelGatilho;
    if (abaAtiva === 'fontes') {
      painelGatilho = this.secaoGatilho('Fontes de webhook',
        h('div.orq-card-cab', h('h2', 'Fontes de webhook'), basePublica ? h('span.mono.apoio', basePublica) : null, btToggleForm('fontes', '+ Nova fonte')),
        'fontes',
        [this.formGatilhoAberto.fontes ? formFonte : null, listaFontes]);
    } else if (abaAtiva === 'regras') {
      painelGatilho = this.secaoGatilho('Regras de gatilho',
        h('div.orq-card-cab', h('h2', 'Regras fan-out'), btToggleForm('regras', '+ Nova regra')),
        'regras',
        [this.formGatilhoAberto.regras ? formRegra : null, listaRegras]);
    } else if (abaAtiva === 'chaves') {
      painelGatilho = this.secaoGatilho('Chaves API de eventos',
        h('div.orq-card-cab', h('h2', 'Chaves API (externo.*)'), btToggleForm('chaves', '+ Nova chave')),
        'chaves',
        [this.formGatilhoAberto.chaves ? formChave : null, listaChaves]);
    } else if (abaAtiva === 'simulador') {
      painelGatilho = h('section.cartao.orq-card', { 'aria-label': 'Simulador de eventos' },
        h('h2', 'Simulador de eventos'),
        formSim,
        this.renderSimulacao(this.ultimaSimulacao),
      );
    } else {
      painelGatilho = this.secaoGatilho('Entregas e eventos recentes',
        h('div.orq-card-cab', h('h2', 'Entregas de webhook & eventos recentes'), barraFiltroRec),
        'entregas',
        recentesItens.length ? [h('ul.orq-mini-lista', recentes), pagRecentes.barra] : h('p.apoio', 'Nenhuma entrega de webhook ou evento recebido com este filtro.'));
    }

    return h('div.lista', { 'data-subvista-ativa': 'gatilhos' },
      this.renderSegredoUnico(),
      h('datalist', { id: 'agenda-catalogo-eventos' }, catalogo.map((n) => h('option', { value: n }))),
      subAbasGatilho,
      painelGatilho,
    );
  }

  render() {
    this._conferirGeracao();
    if (this.btVerIdeias) this.btVerIdeias.hidden = ehSoApps();
    if (!this.situacao[this.subvista]) {
      this.carregarSubvista(this.subvista, false);
      return;
    }
    if (this.velhos.has(GRUPO[this.subvista]) && this._visivel()) {
      this.carregarSubvista(this.subvista, true, { silencioso: true });
      return;
    }
    const foco = this._capturarFoco();
    const abertos = capturarDetalhesAbertos(this.corpo);
    let conteudo;
    if (this.subvista === 'tarefas') conteudo = this.renderTarefas();
    else if (this.subvista === 'agendados') conteudo = this.renderAgendados();
    else if (this.subvista === 'rotinas') conteudo = this.renderRotinasOuScripts(false);
    else if (this.subvista === 'scripts') conteudo = this.renderRotinasOuScripts(true);
    else conteudo = this.renderGatilhos();
    limpar(this.corpo, conteudo);
    restaurarDetalhesAbertos(this.corpo, abertos);
    this._restaurarFoco(foco);
  }
}
