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
  'muse_auto_aprovar',
  'muse_expandir_pendentes',
  'muse_preferir_sempre_permitir',
  'tema',
  'usar_debugger',
]);

export const CHAVE_MUSE_COTA_CACHE = 'muse_cota_cache';
export const CHAVE_MUSE_APROVACOES_LOG = 'muse_aprovacoes_log';

const SET_CHAVES_PAINEL = new Set(CHAVES_CONFIG_PAINEL);

export const CONFIG_PADRAO = Object.freeze({
  url_base: '',
  token: '',
  chave_servidor: '',
  sessao: null,
  modo: 'todas',
  pausada: false,
  perguntar_dominio_novo: true,
  allowlist_transfer: [],
  dominios_bloqueados: [],
  dominios_autorizados: [],
  mensageiros_protegidos: MENSAGEIROS_PROTEGIDOS_PADRAO,
  muse_aprovacao: 'perguntar', // 'perguntar' | 'somente_leitura' | 'tudo_exceto_pagamento'
  muse_auto_aprovar: false,
  muse_expandir_pendentes: false,
  muse_preferir_sempre_permitir: false,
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
    chave_servidor: s.chave_servidor,
    sessao: s.sessao,
    modo: s.modo,
    pausada: s.pausada,
    perguntar_dominio_novo: s.perguntar_dominio_novo,
    allowlist_transfer: [...s.allowlist_transfer],
    dominios_bloqueados: [...s.dominios_bloqueados],
    dominios_autorizados: [...s.dominios_autorizados],
    mensageiros_protegidos: [...s.mensageiros_protegidos],
    muse_aprovacao: s.muse_aprovacao,
    muse_auto_aprovar: s.muse_auto_aprovar,
    muse_expandir_pendentes: s.muse_expandir_pendentes,
    muse_preferir_sempre_permitir: s.muse_preferir_sempre_permitir,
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

  let chaveServidor = '';
  if (typeof cru.chave_servidor === 'string') {
    const cs = cru.chave_servidor.trim();
    if (/^[A-Za-z0-9_-]{43}$/.test(cs)) {
      chaveServidor = cs;
    }
  }

  return {
    url_base: urlBase,
    token,
    chave_servidor: chaveServidor,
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
    muse_auto_aprovar: Boolean(cru.muse_auto_aprovar),
    muse_expandir_pendentes: Boolean(cru.muse_expandir_pendentes),
    muse_preferir_sempre_permitir: Boolean(cru.muse_preferir_sempre_permitir),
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
        chave_servidor: '',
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

    async lerCotaMuseCache() {
      const bruto = await localStore.get([CHAVE_MUSE_COTA_CACHE]);
      const cota = bruto?.[CHAVE_MUSE_COTA_CACHE];
      return cota && typeof cota === 'object' ? cota : null;
    },

    async salvarCotaMuseCache(cota) {
      if (!cota || typeof cota !== 'object') return null;
      await localStore.set({ [CHAVE_MUSE_COTA_CACHE]: cota });
      return cota;
    },

    async lerLogAprovacoesMuse() {
      const diaHoje = new Date().toISOString().slice(0, 10);
      const bruto = await localStore.get([CHAVE_MUSE_APROVACOES_LOG]);
      const log = bruto?.[CHAVE_MUSE_APROVACOES_LOG];
      if (!log || typeof log !== 'object') {
        return { data_dia: diaHoje, hoje: 0, recentes: [] };
      }
      const recentes = Array.isArray(log.recentes) ? log.recentes.slice(0, 30) : [];
      const hoje = log.data_dia === diaHoje && Number.isFinite(Number(log.hoje)) ? Number(log.hoje) : 0;
      return { data_dia: diaHoje, hoje, recentes };
    },

    async registrarAprovacaoMuse(entrada = {}) {
      const atual = await this.lerLogAprovacoesMuse();
      const item = {
        em: Date.now(),
        titulo: String(entrada.titulo || 'Solicitação na Meta Muse AI').slice(0, 96),
        acao: String(entrada.acao || 'Permitir').slice(0, 40),
        classificacao: String(entrada.classificacao || 'leitura').slice(0, 32),
        origem: String(entrada.origem || 'agente').slice(0, 24),
      };
      const proximo = {
        data_dia: atual.data_dia,
        hoje: atual.hoje + 1,
        recentes: [item, ...atual.recentes].slice(0, 30),
      };
      await localStore.set({ [CHAVE_MUSE_APROVACOES_LOG]: proximo });
      return proximo;
    },

    async limparLogAprovacoesMuse() {
      const diaHoje = new Date().toISOString().slice(0, 10);
      const vazio = { data_dia: diaHoje, hoje: 0, recentes: [] };
      await localStore.set({ [CHAVE_MUSE_APROVACOES_LOG]: vazio });
      return vazio;
    },
  };
}
