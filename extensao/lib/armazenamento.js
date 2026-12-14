// Camada de persistência da extensão (chrome.storage.local + chrome.storage.session).
// Defaults estritamente seguros: url_base vazia, token vazio, allowlist_transfer = [],
// dominios_bloqueados = [], perguntar_dominio_novo = true, modo = 'todas'.

import { normalizarDominio, normalizarEntradaAllowlist, validarUrlBase } from './dominios.js';
import { normalizarPoliticaAprovacaoMuse } from './muse.js';

export const MODOS_OPERACAO = Object.freeze(['todas', 'grupo', 'aprovar']);

export const MENSAGEIROS_PROTEGIDOS_PADRAO = Object.freeze([
  'web.whatsapp.com',
  'web.telegram.org',
]);

/** Chaves estritamente permitidas para alteração via ORQ_SALVAR_CONFIG no Side Panel. */
export const CHAVES_CONFIG_PAINEL = Object.freeze([
  'modo',
  'perguntar_dominio_novo',
  'allowlist_transfer',
  'dominios_bloqueados',
  'dominios_autorizados',
  'mensageiros_protegidos',
  'muse_aprovacao',
  'tema',
  'usar_debugger',
]);

const SET_CHAVES_PAINEL = new Set(CHAVES_CONFIG_PAINEL);

export const CONFIG_PADRAO = Object.freeze({
  url_base: '',
  token: '',
  sessao: null,
  modo: 'todas',
  pausada: false,
  perguntar_dominio_novo: true,
  allowlist_transfer: [],
  dominios_bloqueados: [],
  dominios_autorizados: [],
  mensageiros_protegidos: MENSAGEIROS_PROTEGIDOS_PADRAO,
  muse_aprovacao: 'perguntar', // 'perguntar' | 'somente_leitura'
  tema: 'sistema', // 'sistema' | 'claro' | 'escuro'
  usar_debugger: true,
});

export const ESTADO_SESSAO_PADRAO = Object.freeze({
  estado_conexao: 'desconectado', // 'desconectado' | 'conectado' | 'pausado' | 'substituido' | 'revogado' | 'erro'
  ultimo_erro: '',
  aviso_aprovacao: '',
  versao_disponivel: null,
  atualizar: false,
  grupo_id: null,
  atividade: null, // { comando_id, acao, tab_id, contexto, iniciado_em } | null
  ajuda: null, // { motivo, tab_id, em } | null
  aprovacoes_pendentes: [],
  historico: [], // últimos 20 eventos resumidos (sem segredos)
  citacao_selecionando: null, // { tab_id, nonce, inicio } | null
  citacao_pendente: null, // citação normalizada esperando o envio, com tab_id | null
  aviso_citacao: '',
});

function limparLista(lista, normalizador) {
  if (!Array.isArray(lista)) return [];
  const vistos = new Set();
  const out = [];
  for (const item of lista) {
    const norm = normalizador(item);
    if (norm && !vistos.has(norm)) {
      vistos.add(norm);
      out.push(norm);
    }
  }
  return out;
}

/** Filtra objeto parcial deixando apenas preferências editáveis pelo Side Panel. */
export function filtrarPreferenciasPainel(parcial) {
  if (!parcial || typeof parcial !== 'object') return {};
  const limpo = {};
  for (const [k, v] of Object.entries(parcial)) {
    if (SET_CHAVES_PAINEL.has(k)) {
      limpo[k] = v;
    }
  }
  return limpo;
}

/** Projeção segura da configuração para o Side Panel: NUNCA inclui o campo `token`. */
export function configParaPainel(cfg) {
  const s = sanitizarConfig(cfg);
  return {
    url_base: s.url_base,
    conectado: Boolean(s.token),
    sessao: s.sessao,
    modo: s.modo,
    pausada: s.pausada,
    perguntar_dominio_novo: s.perguntar_dominio_novo,
    allowlist_transfer: [...s.allowlist_transfer],
    dominios_bloqueados: [...s.dominios_bloqueados],
    dominios_autorizados: [...s.dominios_autorizados],
    mensageiros_protegidos: [...s.mensageiros_protegidos],
    muse_aprovacao: s.muse_aprovacao,
    tema: s.tema,
    usar_debugger: s.usar_debugger,
  };
}

export function sanitizarConfig(cru = {}) {
  const modo = MODOS_OPERACAO.includes(cru.modo) ? cru.modo : CONFIG_PADRAO.modo;
  const tema = ['sistema', 'claro', 'escuro'].includes(cru.tema) ? cru.tema : CONFIG_PADRAO.tema;

  let urlBase = '';
  if (typeof cru.url_base === 'string' && cru.url_base.trim()) {
    const v = validarUrlBase(cru.url_base);
    if (v.ok) urlBase = v.url;
  }

  let token = '';
  if (typeof cru.token === 'string') {
    const t = cru.token.trim();
    if (t.startsWith('orqchrome:') && t.length >= 26) {
      token = t;
    }
  }

  return {
    url_base: urlBase,
    token,
    sessao: cru.sessao && typeof cru.sessao === 'object' ? { ...cru.sessao } : null,
    modo,
    pausada: Boolean(cru.pausada),
    perguntar_dominio_novo:
      typeof cru.perguntar_dominio_novo === 'boolean'
        ? cru.perguntar_dominio_novo
        : CONFIG_PADRAO.perguntar_dominio_novo,
    allowlist_transfer: limparLista(cru.allowlist_transfer, normalizarEntradaAllowlist),
    dominios_bloqueados: limparLista(cru.dominios_bloqueados, normalizarDominio),
    dominios_autorizados: limparLista(cru.dominios_autorizados, normalizarDominio),
    mensageiros_protegidos:
      cru.mensageiros_protegidos === undefined
        ? [...MENSAGEIROS_PROTEGIDOS_PADRAO]
        : limparLista(cru.mensageiros_protegidos, normalizarDominio),
    muse_aprovacao: normalizarPoliticaAprovacaoMuse(cru.muse_aprovacao),
    tema,
    usar_debugger: typeof cru.usar_debugger === 'boolean' ? cru.usar_debugger : true,
  };
}

/** Cria adaptador de armazenamento sobre `chrome.storage` (ou memória em testes unitários). */
export function criarArmazenamento(storageApi) {
  const localMem = { ...CONFIG_PADRAO };
  const sessaoMem = { ...ESTADO_SESSAO_PADRAO };

  const localStore = storageApi?.local || {
    async get(keys) {
      if (!keys) return { ...localMem };
      const out = {};
      for (const k of Array.isArray(keys) ? keys : Object.keys(keys)) {
        out[k] = localMem[k];
      }
      return out;
    },
    async set(obj) {
      Object.assign(localMem, obj);
    },
  };

  const sessionStore = storageApi?.session || {
    async get(keys) {
      if (!keys) return { ...sessaoMem };
      const out = {};
      for (const k of Array.isArray(keys) ? keys : Object.keys(keys)) {
        out[k] = sessaoMem[k];
      }
      return out;
    },
    async set(obj) {
      Object.assign(sessaoMem, obj);
    },
  };

  return {
    async lerConfig() {
      const bruto = await localStore.get(Object.keys(CONFIG_PADRAO));
      return sanitizarConfig({ ...CONFIG_PADRAO, ...bruto });
    },

    async salvarConfig(parcial) {
      const atual = await this.lerConfig();
      const proximo = sanitizarConfig({ ...atual, ...parcial });
      await localStore.set(proximo);
      return proximo;
    },

    async limparSessao(motivoEstado = 'desconectado', mensagemErro = '') {
      const cfg = await this.salvarConfig({
        token: '',
        sessao: null,
        pausada: false,
      });
      const runtime = await this.salvarEstadoSessao({
        estado_conexao: motivoEstado,
        ultimo_erro: mensagemErro,
        atividade: null,
        ajuda: null,
        aprovacoes_pendentes: [],
        citacao_selecionando: null,
        citacao_pendente: null,
        aviso_citacao: '',
      });
      return { cfg, runtime };
    },

    async lerEstadoSessao() {
      const bruto = await sessionStore.get(Object.keys(ESTADO_SESSAO_PADRAO));
      return {
        ...ESTADO_SESSAO_PADRAO,
        ...bruto,
        aprovacoes_pendentes: Array.isArray(bruto.aprovacoes_pendentes)
          ? bruto.aprovacoes_pendentes
          : [],
        historico: Array.isArray(bruto.historico) ? bruto.historico : [],
      };
    },

    async salvarEstadoSessao(parcial) {
      const atual = await this.lerEstadoSessao();
      const proximo = { ...atual, ...parcial };
      await sessionStore.set(proximo);
      return proximo;
    },

    async registrarHistorico(entrada) {
      const atual = await this.lerEstadoSessao();
      const item = {
        em: Date.now(),
        acao: String(entrada.acao || ''),
        resumo: String(entrada.resumo || '').slice(0, 140),
        ok: entrada.ok !== false,
      };
      const historico = [item, ...atual.historico].slice(0, 20);
      return this.salvarEstadoSessao({ historico });
    },
  };
}
