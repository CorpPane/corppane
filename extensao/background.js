// Service Worker MV3 da Extensão Chrome Orquestrador v0.4.2 (CADERNO-7 §5; citação de trecho,; mensageiros protegidos,; Meta Muse AI).
// Orquestra pareamento, long-poll contínuo com geração atômica e alarme keep-alive,
// 25 ações, grupo roxo de abas, aprovações com prazo/cancelamento, overlay na aba
// e ponte Side Panel com validação estrita de remetente (sender).

import {
  CHAVE_MUSE_APROVACOES_LOG,
  CHAVE_MUSE_COTA_CACHE,
  CHAVE_MUSE_GATILHOS,
  CHAVE_MUSE_PASTAS,
  configParaPainel,
  criarArmazenamento,
  filtrarPreferenciasPainel,
} from './lib/armazenamento.js';
import { criarClienteProtocolo, VERSAO_EXTENSAO } from './lib/protocolo.js';
import { PRODUTO } from './lib/produto.js';
import { criarExecutorAcoes } from './lib/acoes.js';
import { descreverAcaoOverlay } from './lib/overlay-texto.js';
import { hostCasaComDominios, normalizarDominio } from './lib/dominios.js';
import { gerarNonceExtensao, pareceConviteCripto, parsearEVerificarConvite } from './lib/convite.js';
import { ehUrlMuse, fnMuseExtrairCotaMain, normalizarCotaMuse, URL_MUSE_INICIAL } from './lib/muse.js';
import {
  citacaoParaPainel,
  formatarCitacaoParaEnvio,
  formatarCitacoesParaEnvio,
  gerarIdCitacao,
  gerarNonceCitacao,
  LIMITES_CITACAO,
  MENSAGENS_CITACAO,
  normalizarCitacao,
  PRAZO_SELECAO_MS,
  validarUrlCitavel,
} from './lib/citar.js';

const ALARME_PULSO = 'orq_chrome_keepalive';
const ALARME_PERIODO_MIN = 0.5;
const MAX_BACKOFF_MS = 15_000;
const CHAVE_OVERLAYS_SESSAO = 'orq_overlays_por_aba';
// Tetos seguros abaixo dos timeouts do servidor (30 s padrão e 95 s em transferir_arquivo,
// deixando 10 s de folga para o download rodar após a aprovação).
export const TIMEOUT_APROVACAO_PADRAO_MS = 25_000;
export const TIMEOUT_APROVACAO_TRANSFER_MS = 85_000;
export const TIMEOUT_EXECUCAO_PADRAO_MS = 45_000;
export const TIMEOUT_EXECUCAO_LONGA_MS = 110_000;
export const LIMIAR_COMANDO_TRAVADO_MS = 125_000;
const ACOES_EXECUCAO_LONGA = new Set(['transferir_arquivo', 'muse']);
const MARGEM_TIMEOUT_EXECUCAO_MS = 2_000;
const LIMIAR_PRAZO_EXPIRADO_MS = 2_000;
const MARGEM_PRAZO_SERVIDOR_MS = 3_000;
const PRAZO_MINIMO_APROVACAO_MS = 1_000;
const ACOES_PERMITIDAS_DE_ABA = new Set(['ORQ_PAUSAR', 'ORQ_PARAR']);
// Ações de leitura/foco que não devem apagar um pedido de ajuda ativa exibido no rodapé da aba.
const ACOES_PASSIVAS_OVERLAY_AJUDA = new Set([
  'ativar_aba',
  'ler',
  'capturar',
  'print',
  'esperar',
  'rede',
  'console',
  'limpar_destaques',
]);
const MAX_PASSOS_TRILHA_ABA = 3;
// Retorno do modo de citação: aceito da aba só se casar com a seleção aberta (aba, quadro e nonce).
const RETORNOS_CITACAO_DE_ABA = new Set(['ORQ_CITACAO_RESULTADO', 'ORQ_CITACAO_CANCELADA']);
const COMANDOS_CITACAO = new Set(['pai', 'filho', 'confirmar', 'cancelar']);
const FOLGA_PRAZO_CITACAO_MS = 15_000;

/**
 * Calcula o prazo seguro do cartão de aprovação usando apenas os tetos seguros da extensão,
 * o tempo já decorrido no mesmo comando (`decorridoMs`) e o campo confiável
 * `comando.prazo_restante_ms` vindo do servidor (jamais `params.prazo_ms`).
 */
export function calcularPrazoAprovacao({
  acao,
  prazoRestanteMs = null,
  decorridoMs = 0,
  timeoutAprovacaoMs = TIMEOUT_APROVACAO_PADRAO_MS,
  timeoutTransferirMs = TIMEOUT_APROVACAO_TRANSFER_MS,
} = {}) {
  const padraoMs = acao === 'transferir_arquivo' ? timeoutTransferirMs : timeoutAprovacaoMs;
  const decorrido =
    typeof decorridoMs === 'number' && Number.isFinite(decorridoMs) && decorridoMs > 0
      ? Math.round(decorridoMs)
      : 0;
  const tetoLocalRestante = Math.max(0, padraoMs - decorrido);

  if (decorrido > 0 && tetoLocalRestante < LIMIAR_PRAZO_EXPIRADO_MS) {
    return { expirado: true, prazoMs: 0 };
  }

  if (typeof prazoRestanteMs === 'number' && Number.isFinite(prazoRestanteMs)) {
    if (prazoRestanteMs <= LIMIAR_PRAZO_EXPIRADO_MS) {
      return { expirado: true, prazoMs: 0 };
    }
    const prazoMs = Math.min(
      tetoLocalRestante,
      Math.max(PRAZO_MINIMO_APROVACAO_MS, Math.round(prazoRestanteMs - MARGEM_PRAZO_SERVIDOR_MS)),
    );
    return { expirado: false, prazoMs };
  }
  return { expirado: false, prazoMs: tetoLocalRestante };
}

function detectarNavegador() {
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent || '' : '';
  const m = /Chrome\/([\d.]+)/.exec(ua);
  return m ? `Chrome ${m[1]}` : 'Chrome';
}

/**
 * Controlador principal testável fora do Chrome (injetando `chromeApi` e `fetchImpl`).
 */
export function criarControladorExtensao({
  chromeApi = globalThis.chrome,
  fetchImpl = globalThis.fetch,
  resolverDns = null,
  autoPoll = true,
  timeoutAprovacaoMs = TIMEOUT_APROVACAO_PADRAO_MS,
  timeoutTransferirMs = TIMEOUT_APROVACAO_TRANSFER_MS,
  timeoutExecucaoMs = TIMEOUT_EXECUCAO_PADRAO_MS,
  timeoutExecucaoLongaMs = TIMEOUT_EXECUCAO_LONGA_MS,
  timeoutFetchPollMs = null,
  limiarPollTravadoMs = null,
  limiarComandoTravadoMs = null,
} = {}) {
  const armazenamento = criarArmazenamento(chromeApi?.storage);
  const protocolo = criarClienteProtocolo(fetchImpl);

  // Controle de geração síncrono (evita corrida entre partida do SW e onAlarm).
  let pollGeracao = 0;
  let pollGeracaoAtiva = 0;
  let pollUltimoInicioEm = 0;
  let executandoComando = false;
  let comandoIniciadoEm = 0;
  let comandoExecucaoSeq = 0;
  const pollAbortsPorGeracao = new Map(); // geracao -> AbortController
  let timerBackoff = null;
  let resolverBackoff = null;
  let aguardandoBackoff = false;

  let backoffMs = 1_000;
  let contadorAprovacao = 0;

  const aprovacoesEmEspera = new Map(); // id -> { resolve, item, timer }
  const ultimosOverlaysPorAba = new Map(); // tabId -> payload
  const trilhaPorAba = new Map(); // tabId -> string[]
  const abasAprovacaoOrfasParaLimpar = new Set();
  let overlayAprovacaoTabId = null;
  let overlaysHidratados = false;
  let promessaHidratarOverlays = null;
  let ajudaLimpaPendenteEm = null;
  let ultimoAjudaServidorFocadaChave = '';

  function sanitizarPayloadOverlay(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const out = {};
    if (typeof raw.estado === 'string' && raw.estado) out.estado = raw.estado;
    if (typeof raw.acao === 'string' && raw.acao) out.acao = raw.acao;
    if (typeof raw.titulo === 'string' && raw.titulo) out.titulo = raw.titulo.slice(0, 120);
    if (typeof raw.contexto === 'string' && raw.contexto) out.contexto = raw.contexto.slice(0, 500);
    if (typeof raw.detalhe === 'string' && raw.detalhe) out.detalhe = raw.detalhe.slice(0, 220);
    if (Array.isArray(raw.passos)) {
      const passosLimpos = raw.passos
        .map((p) => (typeof p === 'string' ? p.trim().slice(0, 64) : ''))
        .filter(Boolean)
        .slice(-MAX_PASSOS_TRILHA_ABA);
      if (passosLimpos.length > 0) out.passos = passosLimpos;
    }
    return Object.keys(out).length > 0 ? out : null;
  }

  function registrarPassoTrilha(tabId, resumoCurto) {
    if (!tabId || !resumoCurto) return [];
    const limpo = String(resumoCurto).trim().slice(0, 64);
    if (!limpo) return trilhaPorAba.get(tabId) || [];
    const atual = trilhaPorAba.get(tabId) || [];
    if (atual[atual.length - 1] !== limpo) {
      atual.push(limpo);
      while (atual.length > MAX_PASSOS_TRILHA_ABA) atual.shift();
      trilhaPorAba.set(tabId, atual);
    }
    return [...atual];
  }

  async function garantirOverlaysRestaurados() {
    if (overlaysHidratados) return;
    if (!promessaHidratarOverlays) {
      promessaHidratarOverlays = (async () => {
        try {
          const sessionStore = chromeApi?.storage?.session;
          if (sessionStore && typeof sessionStore.get === 'function') {
            const bruto = await sessionStore.get([CHAVE_OVERLAYS_SESSAO]);
            const mapa = bruto?.[CHAVE_OVERLAYS_SESSAO];
            if (mapa && typeof mapa === 'object' && !Array.isArray(mapa)) {
              let limpouOrfao = false;
              for (const [chave, val] of Object.entries(mapa)) {
                const tabId = Number(chave);
                const payload = sanitizarPayloadOverlay(val);
                if (!Number.isInteger(tabId) || tabId <= 0 || !payload) continue;
                if (payload.acao === 'aprovacao' && aprovacoesEmEspera.size === 0) {
                  abasAprovacaoOrfasParaLimpar.add(tabId);
                  limpouOrfao = true;
                  continue;
                }
                if (!ultimosOverlaysPorAba.has(tabId)) {
                  ultimosOverlaysPorAba.set(tabId, payload);
                }
              }
              if (limpouOrfao) {
                overlaysHidratados = true;
                await persistirOverlaysSessao();
              }
            }
          }
        } catch {
          // fallback seguro em memória quando chrome.storage.session não estiver disponível
        } finally {
          overlaysHidratados = true;
        }
      })();
    }
    await promessaHidratarOverlays;
  }

  async function persistirOverlaysSessao() {
    try {
      const sessionStore = chromeApi?.storage?.session;
      if (!sessionStore || typeof sessionStore.set !== 'function') return;
      const obj = {};
      for (const [tabId, payload] of ultimosOverlaysPorAba.entries()) {
        if (payload?.acao === 'aprovacao') continue;
        obj[String(tabId)] = payload;
      }
      await sessionStore.set({ [CHAVE_OVERLAYS_SESSAO]: obj });
    } catch {
      // fallback seguro em memória
    }
  }

  async function removerOverlayRegistrado(tabId) {
    if (!tabId) return;
    trilhaPorAba.delete(tabId);
    await garantirOverlaysRestaurados();
    if (ultimosOverlaysPorAba.delete(tabId)) {
      await persistirOverlaysSessao();
    }
  }

  function notificarPainel() {
    chromeApi?.runtime?.sendMessage?.({ tipo: 'ORQ_ESTADO_ATUALIZADO' })?.catch?.(() => {});
  }

  function validarRemetenteMensagem(msg, sender) {
    if (!sender || typeof sender !== 'object') {
      return {
        ok: false,
        erro: { codigo: 'extensao.remetente_nao_autorizado', mensagem: 'Remetente da mensagem ausente.' },
      };
    }

    const extId = chromeApi?.runtime?.id;
    if (extId && sender.id !== extId) {
      return {
        ok: false,
        erro: { codigo: 'extensao.remetente_nao_autorizado', mensagem: 'Origem externa não autorizada.' },
      };
    }

    // Mensagem vinda de uma aba web (content script): aceita Pausar/Parar,
    // confirmação de ajuda ativa pelo botão "Já fiz" no quadro principal,
    // retorno da citação (conferido contra a seleção aberta) e cota vinda exclusivamente de muse.ai.
    if (sender.tab) {
      if (ACOES_PERMITIDAS_DE_ABA.has(msg.tipo) || RETORNOS_CITACAO_DE_ABA.has(msg.tipo)) {
        return { ok: true, origem: 'aba' };
      }
      if (msg.tipo === 'ORQ_LIMPAR_AJUDA' && (sender.frameId === undefined || sender.frameId === 0)) {
        return { ok: true, origem: 'aba' };
      }
      if (
        msg.tipo === 'ORQ_MUSE_COTA_EXTRAIDA' &&
        /^https:\/\/(?:[^/]+\.)?muse\.ai(?:\/|$)/i.test(String(sender.tab?.url || '').trim()) &&
        (sender.frameId === undefined || sender.frameId === 0)
      ) {
        return { ok: true, origem: 'aba' };
      }
      return {
        ok: false,
        erro: {
          codigo: 'extensao.remetente_nao_autorizado',
          mensagem: 'Esta ação é permitida apenas a partir do painel lateral.',
        },
      };
    }

    // Demais ações exigem origem exata da página do Side Panel da própria extensão.
    const urlPainel = chromeApi?.runtime?.getURL?.('sidepanel.html') || '';
    if (!urlPainel || sender.url !== urlPainel) {
      return {
        ok: false,
        erro: {
          codigo: 'extensao.remetente_nao_autorizado',
          mensagem: 'Remetente fora do painel lateral não autorizado.',
        },
      };
    }

    return { ok: true, origem: 'painel' };
  }

  async function injetarOverlaySeNecessario(tabId) {
    if (!chromeApi?.scripting?.executeScript) return;
    try {
      await chromeApi.scripting.executeScript({
        target: { tabId },
        files: ['content-overlay.js'],
      });
    } catch {
      // ignora páginas restritas (chrome://, extensões)
    }
  }

  async function notificarOverlay(tabId, payload) {
    if (!tabId) return;
    await garantirOverlaysRestaurados();
    const anterior = ultimosOverlaysPorAba.get(tabId);
    const forcar = Boolean(payload?.forcar);
    let payloadLimpo = sanitizarPayloadOverlay(payload) || { estado: 'executando' };

    // Não deixa ações passivas (ativar_aba, ler, print, esperar...) apagarem o pedido de ajuda ativa.
    if (
      !forcar &&
      anterior?.estado === 'ajuda' &&
      anterior?.acao === 'ajuda' &&
      payloadLimpo.estado !== 'ajuda' &&
      payloadLimpo.estado !== 'pausado' &&
      ACOES_PASSIVAS_OVERLAY_AJUDA.has(payloadLimpo.acao || '')
    ) {
      payloadLimpo = anterior;
    } else if (
      (payloadLimpo.estado === 'executando' || payloadLimpo.estado === 'concluido') &&
      !payloadLimpo.passos
    ) {
      const passosAba = trilhaPorAba.get(tabId);
      if (passosAba && passosAba.length > 0) {
        payloadLimpo = { ...payloadLimpo, passos: [...passosAba] };
      }
    }

    ultimosOverlaysPorAba.set(tabId, payloadLimpo);
    await persistirOverlaysSessao();
    await injetarOverlaySeNecessario(tabId);
    try {
      await chromeApi.tabs.sendMessage(tabId, {
        tipo: 'ORQ_OVERLAY_ATUALIZAR',
        ...payloadLimpo,
      });
    } catch {
      // aba pode estar carregando ou sem content script
    }
  }

  async function ocultarOverlayParaCaptura(tabId, oculto) {
    if (!tabId) return;
    try {
      await chromeApi.tabs.sendMessage(tabId, {
        tipo: 'ORQ_OVERLAY_OCULTAR_CAPTURA',
        oculto: Boolean(oculto),
      });
    } catch {
      // ignora se overlay não montado
    }
  }

  async function removerTodosOverlays() {
    await garantirOverlaysRestaurados();
    for (const tabId of [...ultimosOverlaysPorAba.keys()]) {
      try {
        await chromeApi.tabs.sendMessage(tabId, { tipo: 'ORQ_OVERLAY_REMOVER' });
      } catch {
        // ignora
      }
    }
    ultimosOverlaysPorAba.clear();
    trilhaPorAba.clear();
    await persistirOverlaysSessao();
  }

  async function atualizarBadgeAprovacoes(qtd) {
    try {
      const action = chromeApi?.action;
      if (!action || typeof action.setBadgeText !== 'function') return;
      if (qtd > 0) {
        if (typeof action.setBadgeBackgroundColor === 'function') {
          await action.setBadgeBackgroundColor({ color: '#d97706' });
        }
        if (typeof action.setBadgeTextColor === 'function') {
          await action.setBadgeTextColor({ color: '#ffffff' });
        }
        await action.setBadgeText({ text: String(qtd) });
      } else {
        await action.setBadgeText({ text: '' });
      }
    } catch {
      // ignora ambientes sem chrome.action (ex.: testes sem mock de action)
    }
  }

  async function limparOverlayAprovacaoSeVazio() {
    if (aprovacoesEmEspera.size > 0) return;
    const alvos = new Set();
    if (overlayAprovacaoTabId) {
      alvos.add(overlayAprovacaoTabId);
      overlayAprovacaoTabId = null;
    }
    for (const [tabId, payload] of ultimosOverlaysPorAba.entries()) {
      if (payload?.acao === 'aprovacao') alvos.add(tabId);
    }
    for (const tabId of abasAprovacaoOrfasParaLimpar) {
      alvos.add(tabId);
    }
    abasAprovacaoOrfasParaLimpar.clear();
    if (alvos.size === 0) return;

    let removeu = false;
    for (const tabId of alvos) {
      if (ultimosOverlaysPorAba.get(tabId)?.acao === 'aprovacao') {
        ultimosOverlaysPorAba.delete(tabId);
        removeu = true;
      }
    }
    if (removeu) {
      await persistirOverlaysSessao();
    }
    for (const tabId of alvos) {
      try {
        await chromeApi?.tabs?.sendMessage?.(tabId, { tipo: 'ORQ_OVERLAY_REMOVER' });
      } catch {
        // aba pode ter fechado ou não ter content script
      }
    }
  }

  async function limparOverlaysOrfaosNoInicio({ removerDomExistente = false } = {}) {
    await garantirOverlaysRestaurados();
    await limparOverlayAprovacaoSeVazio();
    if (aprovacoesEmEspera.size === 0) {
      await armazenamento.salvarEstadoSessao({ aprovacoes_pendentes: [] }).catch(() => {});
      await atualizarBadgeAprovacoes(0);
    }
    if (removerDomExistente && chromeApi?.tabs?.query && chromeApi?.scripting?.executeScript) {
      try {
        const abas = (await chromeApi.tabs.query({})) || [];
        for (const aba of abas) {
          if (!aba?.id || !/^https?:\/\//i.test(String(aba.url || ''))) continue;
          await chromeApi.scripting
            .executeScript({
              target: { tabId: aba.id },
              func: () => {
                const el = document.getElementById('orquestrador-chrome-overlay-v3');
                if (el) el.remove();
              },
            })
            .catch(() => {});
        }
      } catch {
        // falha silenciosa em abas restritas ou mocks
      }
    }
  }

  async function alertarAbaAtivaAprovacao(item) {
    try {
      if (!aprovacoesEmEspera.has(item.id)) return;
      const tabsApi = chromeApi?.tabs;
      if (!tabsApi || typeof tabsApi.query !== 'function') return;
      const ativas = (await tabsApi.query({ active: true, currentWindow: true })) || [];
      const aba = ativas[0];
      if (!aba || !aba.id || !/^https?:\/\//i.test(String(aba.url || ''))) return;
      const cfg = await armazenamento.lerConfig();
      if (!aprovacoesEmEspera.has(item.id)) return;
      let host = normalizarDominio(aba.url || '');
      if (!host) {
        try {
          host = new URL(aba.url).hostname.toLowerCase();
        } catch {
          host = '';
        }
      }
      if (host && cfg.dominios_bloqueados.length > 0 && hostCasaComDominios(host, cfg.dominios_bloqueados)) {
        return;
      }
      const alvo = item.dominio || item.acao;
      const detalheAcao = item.contexto || item.resumo || '';
      const textoAprov = detalheAcao && detalheAcao !== alvo
        ? `Aprovação pendente (${alvo}): ${detalheAcao} — clique no ícone ${PRODUTO} para aprovar.`
        : `Aprovação pendente (${alvo}) — clique no ícone ${PRODUTO} para aprovar.`;
      overlayAprovacaoTabId = aba.id;
      await notificarOverlay(aba.id, {
        estado: 'ajuda',
        acao: 'aprovacao',
        titulo: 'Aprovação necessária',
        contexto: textoAprov,
        detalhe: `Abra o painel lateral do ${PRODUTO} para aprovar ou negar.`,
      });
      if (!aprovacoesEmEspera.has(item.id)) {
        await limparOverlayAprovacaoSeVazio();
      }
    } catch {
      // best-effort: nunca impede a aprovação no Side Panel
    }
  }

  async function atualizarListaAprovacoes(extras = {}) {
    const lista = [...aprovacoesEmEspera.values()].map((v) => v.item);
    await armazenamento.salvarEstadoSessao({ aprovacoes_pendentes: lista, ...extras });
    await atualizarBadgeAprovacoes(lista.length);
    if (lista.length === 0) {
      await limparOverlayAprovacaoSeVazio();
    }
    notificarPainel();
  }

  async function solicitarAprovacao(pedido) {
    const { expirado, prazoMs } = calcularPrazoAprovacao({
      acao: pedido.acao,
      prazoRestanteMs: pedido.prazo_restante_ms,
      decorridoMs: pedido.decorrido_ms,
      timeoutAprovacaoMs,
      timeoutTransferirMs,
    });
    if (expirado) {
      return { decisao: 'negar', expirado: true };
    }

    const id = `apr_${Date.now()}_${++contadorAprovacao}`;
    const agora = Date.now();
    const item = {
      id,
      tipo: pedido.tipo,
      acao: pedido.acao,
      dominio: pedido.dominio || '',
      resumo: pedido.resumo || pedido.dominio || pedido.acao,
      contexto: pedido.contexto || '',
      criado_em: agora,
      expira_em: agora + prazoMs,
      prazo_ms: prazoMs,
    };

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        const entrada = aprovacoesEmEspera.get(id);
        if (!entrada) return;
        aprovacoesEmEspera.delete(id);
        atualizarListaAprovacoes({
          aviso_aprovacao: `Pedido de aprovação expirado (${item.acao}).`,
        })
          .then(() =>
            armazenamento.registrarHistorico({
              acao: item.acao,
              resumo: 'Aprovação expirada por tempo limite',
              ok: false,
            }),
          )
          .catch(() => {});
        entrada.resolve({ decisao: 'negar', expirado: true });
      }, prazoMs);

      aprovacoesEmEspera.set(id, { resolve, item, timer });
      atualizarListaAprovacoes({ aviso_aprovacao: '' }).catch(() => {});
      alertarAbaAtivaAprovacao(item).catch(() => {});
    });
  }

  async function resolverAprovacao(id, decisao) {
    const entrada = aprovacoesEmEspera.get(id);
    if (!entrada) return false;
    clearTimeout(entrada.timer);
    aprovacoesEmEspera.delete(id);
    const cfgAtual = await armazenamento.lerConfig();
    if (cfgAtual.pausada) {
      await atualizarListaAprovacoes({ aviso_aprovacao: '' });
      entrada.resolve({ decisao: 'negar', cancelado: true, motivo: 'pausado' });
      return false;
    }
    if (typeof entrada.item?.expira_em === 'number' && Date.now() >= entrada.item.expira_em) {
      await atualizarListaAprovacoes({
        aviso_aprovacao: `Pedido de aprovação expirado (${entrada.item.acao}).`,
      });
      await armazenamento
        .registrarHistorico({
          acao: entrada.item.acao,
          resumo: 'Aprovação expirada por tempo limite',
          ok: false,
        })
        .catch(() => {});
      entrada.resolve({ decisao: 'negar', expirado: true });
      return false;
    }
    await atualizarListaAprovacoes({ aviso_aprovacao: '' });
    entrada.resolve({ decisao });
    return true;
  }

  async function cancelarTodasAprovacoes(motivo = 'cancelado') {
    for (const [id, entrada] of [...aprovacoesEmEspera.entries()]) {
      clearTimeout(entrada.timer);
      aprovacoesEmEspera.delete(id);
      entrada.resolve({ decisao: 'negar', cancelado: true, motivo });
    }
    await atualizarListaAprovacoes({ aviso_aprovacao: '' });
  }

  /**
   * Libera imediatamente aprovações pendentes quando a pessoa eleva o modo (ex.: `acesso_total`)
   * ou desativa a trava que gerou aquela pendência (`perguntar_dominio_novo: false`, `muse_aprovacao: 'tudo'`).
   */
  async function liberarAprovacoesCompativeis(cfgAtual) {
    if (!cfgAtual || cfgAtual.pausada || aprovacoesEmEspera.size === 0) return;
    const acessoTotal = cfgAtual.modo === 'acesso_total';
    for (const [id, entrada] of [...aprovacoesEmEspera.entries()]) {
      const tipo = entrada.item?.tipo;
      const deveLiberar =
        acessoTotal ||
        (tipo === 'dominio_novo' && !cfgAtual.perguntar_dominio_novo) ||
        (tipo === 'acao_mutavel' && cfgAtual.modo !== 'aprovar') ||
        (tipo === 'muse_aprovacao' && cfgAtual.muse_aprovacao === 'tudo');
      if (deveLiberar) {
        await resolverAprovacao(id, 'desta_vez');
      }
    }
  }

  function calcularAssinaturaConfigServidor(cfgSrv) {
    if (!cfgSrv || typeof cfgSrv !== 'object') return '';
    const modo = typeof cfgSrv.modo === 'string' ? cfgSrv.modo.trim() : 'todas';
    const perguntar = cfgSrv.perguntar_dominio_novo === false ? '0' : '1';
    const allow = Array.isArray(cfgSrv.allowlist_transfer)
      ? cfgSrv.allowlist_transfer
          .map((d) => String(d || '').trim().toLowerCase())
          .filter(Boolean)
          .sort()
          .join(',')
      : '';
    return `${modo}|${perguntar}|${allow}`;
  }

  /**
   * Aplica configuração vinda do servidor (alterada pela pessoa na tela Conexões) sem sobrescrever
   * escolhas feitas localmente no Side Panel quando o servidor não teve mudança nova.
   */
  async function sincronizarConfigServidorSeMudou(cfgSrv) {
    if (!cfgSrv || typeof cfgSrv !== 'object') return;
    const cfgLocal = await armazenamento.lerConfig();
    const assinatura = calcularAssinaturaConfigServidor(cfgSrv);
    if (!assinatura) return;
    const atualizadoEm =
      typeof cfgSrv.atualizado_em === 'number' && Number.isFinite(cfgSrv.atualizado_em) && cfgSrv.atualizado_em > 0
        ? Math.round(cfgSrv.atualizado_em)
        : 0;
    const mudouPorPatch = atualizadoEm > 0 && atualizadoEm > cfgLocal.config_servidor_em;
    const mudouEntreRestarts =
      Boolean(cfgLocal.config_servidor_assinatura) && assinatura !== cfgLocal.config_servidor_assinatura;
    const primeiraSincroniaCustomizada =
      !cfgLocal.config_servidor_assinatura &&
      (cfgSrv.modo !== 'todas' ||
        cfgSrv.perguntar_dominio_novo === false ||
        (Array.isArray(cfgSrv.allowlist_transfer) && cfgSrv.allowlist_transfer.length > 0));

    if (!mudouPorPatch && !mudouEntreRestarts && !primeiraSincroniaCustomizada) {
      if (!cfgLocal.config_servidor_assinatura) {
        await armazenamento.salvarConfig({
          config_servidor_assinatura: assinatura,
          config_servidor_em: Math.max(cfgLocal.config_servidor_em, atualizadoEm),
        });
      }
      return;
    }

    const parcial = {
      config_servidor_assinatura: assinatura,
      config_servidor_em: Math.max(cfgLocal.config_servidor_em, atualizadoEm),
    };
    if (typeof cfgSrv.modo === 'string' && cfgSrv.modo.trim()) {
      parcial.modo = cfgSrv.modo.trim();
    }
    if (typeof cfgSrv.perguntar_dominio_novo === 'boolean') {
      parcial.perguntar_dominio_novo = cfgSrv.perguntar_dominio_novo;
    }
    if (Array.isArray(cfgSrv.allowlist_transfer)) {
      parcial.allowlist_transfer = cfgSrv.allowlist_transfer;
    }
    const proximo = await armazenamento.salvarConfig(parcial);
    await liberarAprovacoesCompativeis(proximo);
    notificarPainel();
  }

  const executor = criarExecutorAcoes({
    chromeApi,
    armazenamento,
    fetchImpl,
    resolverDns,
    solicitarAprovacao,
    notificarOverlay,
    ocultarOverlayParaCaptura,
  });

  function acordarBackoff() {
    if (timerBackoff) {
      clearTimeout(timerBackoff);
      timerBackoff = null;
    }
    if (resolverBackoff) {
      const fn = resolverBackoff;
      resolverBackoff = null;
      aguardandoBackoff = false;
      fn();
    }
  }

  function interromperPoll() {
    pollGeracaoAtiva = 0;
    pollUltimoInicioEm = 0;
    pollGeracao++;
    acordarBackoff();
    for (const [ger, ctrl] of [...pollAbortsPorGeracao.entries()]) {
      pollAbortsPorGeracao.delete(ger);
      try {
        ctrl.abort();
      } catch {
        // ignora
      }
    }
  }

  async function tratarRevogacao(mensagem) {
    interromperPoll();
    await cancelarTodasAprovacoes('revogado');
    await executor.desanexarTodosDebuggers();
    await removerTodosOverlays();
    await armazenamento.limparSessao('revogado', mensagem || 'Sessão revogada. Gere um novo código para conectar.');
    notificarPainel();
  }

  async function detectarUsoMuse(abas = []) {
    const temAbaMuse = abas.some((a) => /^https:\/\/(?:[^/]+\.)?muse\.ai(?:\/|$)/i.test(String(a?.url || '')));
    if (temAbaMuse) return true;
    try {
      const [cota, pastas, log, cfg] = await Promise.all([
        typeof armazenamento.lerCotaMuseCache === 'function' ? armazenamento.lerCotaMuseCache() : null,
        typeof armazenamento.lerPastasMuse === 'function' ? armazenamento.lerPastasMuse() : null,
        typeof armazenamento.lerLogAprovacoesMuse === 'function' ? armazenamento.lerLogAprovacoesMuse() : null,
        typeof armazenamento.lerConfig === 'function' ? armazenamento.lerConfig() : null,
      ]);
      const temCota = Boolean(cota && (Number.isFinite(Number(cota.percent_used)) || Number.isFinite(Number(cota.atualizado_em))));
      const temPastas = Boolean(pastas && ((pastas.grupos && pastas.grupos.length > 0) || Object.keys(pastas.atribuicoes || {}).length > 0));
      const temLog = Boolean(log && ((log.recentes && log.recentes.length > 0) || Number(log.hoje) > 0));
      const temAuto = Boolean(cfg && (cfg.muse_auto_aprovar || (cfg.muse_aprovacao && cfg.muse_aprovacao !== 'perguntar')));
      return temCota || temPastas || temLog || temAuto;
    } catch {
      return false;
    }
  }

  async function coletarPulso(esperaMs = 25_000) {
    let abasTotal = 0;
    let titulo = '';
    let url = '';
    let abas = [];
    try {
      abas = (await chromeApi.tabs.query({})) || [];
      abasTotal = abas.length;
      const ativa = abas.find((a) => a.active) || abas[0];
      if (ativa) {
        titulo = String(ativa.title || '');
        url = String(ativa.url || '');
      }
    } catch {
      // ignora em ambiente mínimo
    }
    const museDetectado = await detectarUsoMuse(abas);
    const pulso = {
      versao: VERSAO_EXTENSAO,
      navegador: detectarNavegador(),
      abas_total: abasTotal,
      aba_ativa_titulo: titulo,
      aba_ativa_url: url,
      muse_detectado: museDetectado,
      espera_ms: esperaMs,
    };
    if (typeof ajudaLimpaPendenteEm === 'number' && ajudaLimpaPendenteEm > 0) {
      pulso.ajuda_limpa_em = ajudaLimpaPendenteEm;
    }
    return pulso;
  }

  async function resolverAbaParaAjudaServidor(tabIdPreferido, cfg) {
    const tabsApi = chromeApi?.tabs;
    if (!tabsApi) return null;
    if (Number.isInteger(tabIdPreferido) && tabIdPreferido > 0 && typeof tabsApi.get === 'function') {
      try {
        const aba = await tabsApi.get(tabIdPreferido);
        if (aba?.id && /^https?:\/\//i.test(String(aba.url || ''))) {
          return aba;
        }
      } catch {
        // aba pode ter fechado; tenta fallback para aba ativa
      }
    }
    if (typeof tabsApi.query === 'function') {
      try {
        const ativas = (await tabsApi.query({ active: true, currentWindow: true })) || [];
        const aba = ativas[0];
        if (!aba?.id || !/^https?:\/\//i.test(String(aba.url || ''))) return null;
        let host = normalizarDominio(aba.url || '');
        if (!host) {
          try {
            host = new URL(aba.url).hostname.toLowerCase();
          } catch {
            host = '';
          }
        }
        if (host && cfg?.dominios_bloqueados?.length > 0 && hostCasaComDominios(host, cfg.dominios_bloqueados)) {
          return null;
        }
        return aba;
      } catch {
        return null;
      }
    }
    return null;
  }

  async function sincronizarAjudaServidor(ajudaSrv, cfg) {
    const runtime = await armazenamento.lerEstadoSessao();
    const ajudaLocal = runtime?.ajuda || null;

    if (ajudaSrv && ajudaSrv.motivo) {
      const emSrv = typeof ajudaSrv.em === 'number' && Number.isFinite(ajudaSrv.em) ? ajudaSrv.em : Date.now();
      // Ignora eco de ajuda que a pessoa acabou de confirmar como pronta localmente.
      if (typeof ajudaLimpaPendenteEm === 'number' && emSrv <= ajudaLimpaPendenteEm) {
        return;
      }
      const abaAlvo = await resolverAbaParaAjudaServidor(ajudaSrv.tab_id, cfg);
      const tabIdFinal = abaAlvo?.id ?? ajudaSrv.tab_id ?? null;
      const mudou =
        !ajudaLocal ||
        ajudaLocal.motivo !== ajudaSrv.motivo ||
        ajudaLocal.tab_id !== tabIdFinal ||
        ajudaLocal.em !== emSrv;

      if (mudou) {
        await armazenamento.salvarEstadoSessao({
          ajuda: { motivo: ajudaSrv.motivo, tab_id: tabIdFinal, em: emSrv, origem: 'servidor' },
        });
      }

      const chaveFoco = `${emSrv}:${tabIdFinal || 0}:${ajudaSrv.motivo}`;
      if (
        abaAlvo?.id &&
        ajudaSrv.tab_id &&
        !abaAlvo.active &&
        ultimoAjudaServidorFocadaChave !== chaveFoco &&
        chromeApi?.tabs?.update
      ) {
        ultimoAjudaServidorFocadaChave = chaveFoco;
        await chromeApi.tabs.update(abaAlvo.id, { active: true }).catch(() => {});
      }

      if (tabIdFinal) {
        const desc = descreverAcaoOverlay({
          acao: 'ajuda',
          params: { motivo: ajudaSrv.motivo },
          contexto: ajudaSrv.motivo,
          fase: 'ajuda',
        });
        await notificarOverlay(tabIdFinal, {
          estado: 'ajuda',
          acao: 'ajuda',
          titulo: desc.titulo,
          contexto: desc.subtitulo,
          detalhe: desc.detalhe,
          forcar: true,
        });
      }
      return;
    }

    // Sem ajuda ativa no servidor: limpa ajuda sincronizada anteriormente se ainda estiver exibida.
    if (ajudaLocal && ajudaLocal.origem === 'servidor') {
      await armazenamento.salvarEstadoSessao({ ajuda: null });
      await garantirOverlaysRestaurados();
      const abasParaAtualizar = new Set();
      if (ajudaLocal.tab_id) abasParaAtualizar.add(ajudaLocal.tab_id);
      for (const [tabId, payload] of ultimosOverlaysPorAba.entries()) {
        if (payload?.estado === 'ajuda' && payload?.acao === 'ajuda') {
          abasParaAtualizar.add(tabId);
        }
      }
      for (const tabId of abasParaAtualizar) {
        await notificarOverlay(tabId, {
          estado: 'concluido',
          acao: 'ajuda_concluida',
          titulo: `${PRODUTO} pronto`,
          contexto: 'Ajuda concluída. Aguardando próximo passo.',
          forcar: true,
        });
      }
    }
  }

  async function limparAjudaAtiva(origem) {
    const runtime = await armazenamento.lerEstadoSessao();
    const ajudaAnterior = runtime?.ajuda || null;
    if (origem === 'aba' && !ajudaAnterior?.motivo) {
      return { ok: false, motivo: 'sem_ajuda_ativa' };
    }
    await armazenamento.salvarEstadoSessao({ ajuda: null });
    const emLimpo =
      typeof ajudaAnterior?.em === 'number' && Number.isFinite(ajudaAnterior.em) && ajudaAnterior.em > 0
        ? ajudaAnterior.em
        : Date.now();
    ajudaLimpaPendenteEm = Math.max(ajudaLimpaPendenteEm || 0, emLimpo);

    await garantirOverlaysRestaurados();
    const abasParaLimpar = new Set();
    if (ajudaAnterior?.tab_id) abasParaLimpar.add(ajudaAnterior.tab_id);
    for (const [tabId, payload] of ultimosOverlaysPorAba.entries()) {
      if (payload?.estado === 'ajuda' && payload?.acao === 'ajuda') {
        abasParaLimpar.add(tabId);
      }
    }
    for (const tabId of abasParaLimpar) {
      await notificarOverlay(tabId, {
        estado: 'concluido',
        acao: 'ajuda_concluida',
        titulo: `${PRODUTO} pronto`,
        contexto: 'Etapa confirmada por você. Aguardando próximo passo.',
        forcar: true,
      });
    }
    notificarPainel();
    if (autoPoll && !executandoComando && pollGeracaoAtiva !== 0) {
      garantirPollVivo(25_000, { forcar: true }).catch(() => {});
    }
    return { ok: true };
  }

  function calcularTimeoutExecucaoComando(cmd) {
    const padrao = ACOES_EXECUCAO_LONGA.has(cmd?.acao) ? timeoutExecucaoLongaMs : timeoutExecucaoMs;
    const tetoBase = typeof padrao === 'number' && Number.isFinite(padrao) && padrao > 0 ? Math.round(padrao) : TIMEOUT_EXECUCAO_PADRAO_MS;
    if (typeof cmd?.prazo_restante_ms === 'number' && Number.isFinite(cmd.prazo_restante_ms) && cmd.prazo_restante_ms > 0) {
      return Math.min(tetoBase, Math.max(5_000, Math.round(cmd.prazo_restante_ms + MARGEM_TIMEOUT_EXECUCAO_MS)));
    }
    return tetoBase;
  }

  async function processarComandoRecebido(cmd, cfg) {
    const minhaExec = ++comandoExecucaoSeq;
    executandoComando = true;
    comandoIniciadoEm = Date.now();
    await armazenamento.salvarEstadoSessao({
      atividade: {
        comando_id: cmd.id,
        acao: cmd.acao,
        contexto: cmd.contexto || '',
        iniciado_em: comandoIniciadoEm,
      },
    });
    notificarPainel();

    const limiteExecMs = calcularTimeoutExecucaoComando(cmd);
    let timerExec = null;
    let resultado;
    try {
      const promExec = Promise.resolve().then(() => executor.executarComando(cmd));
      promExec.catch(() => {});
      resultado = await Promise.race([
        promExec,
        new Promise((_, reject) => {
          timerExec = setTimeout(() => {
            reject(
              new Error(
                `Tempo esgotado na extensão ao executar "${cmd.acao}" (${Math.max(1, Math.round(limiteExecMs / 1000))} s).`,
              ),
            );
          }, limiteExecMs);
          if (timerExec && typeof timerExec.unref === 'function') timerExec.unref();
        }),
      ]);
    } catch (err) {
      resultado = {
        ok: false,
        dados: {},
        erro: String(err?.message || err || 'Erro inesperado ao executar comando.'),
      };
    } finally {
      if (timerExec) clearTimeout(timerExec);
      if (comandoExecucaoSeq === minhaExec) {
        executandoComando = false;
        comandoIniciadoEm = 0;
        await armazenamento.salvarEstadoSessao({ atividade: null }).catch(() => {});
      }
    }

    const descConcluido = resultado.ok
      ? descreverAcaoOverlay({
          acao: cmd.acao,
          params: cmd.parametros,
          contexto: cmd.contexto,
          fase: 'concluido',
          dados: resultado.dados,
        })
      : null;

    await armazenamento.registrarHistorico({
      acao: cmd.acao,
      resumo: resultado.ok ? descConcluido.subtitulo : resultado.erro,
      ok: resultado.ok,
    });
    notificarPainel();

    let resp;
    try {
      resp = await protocolo.responderComando({
        urlBase: cfg.url_base,
        token: cfg.token,
        comandoId: cmd.id,
        ok: resultado.ok,
        dados: resultado.dados || {},
        erro: resultado.ok ? null : (resultado.erro || 'Erro ao executar comando.'),
        imagemBase64: resultado.imagemBase64 || null,
      });
    } catch (err) {
      await armazenamento
        .salvarEstadoSessao({
          estado_conexao: 'erro',
          ultimo_erro: String(err?.message || 'Falha ao enviar resposta do comando ao servidor.'),
        })
        .catch(() => {});
      notificarPainel();
      return { revogado: false, resultado, erro_envio: true };
    }

    if (!resp.ok && resp.revogado) {
      await tratarRevogacao(resp.erro?.mensagem);
      return { revogado: true };
    }

    if (cmd.acao === 'fechar_aba' && resultado.ok && resultado.dados?.tab_id) {
      await removerOverlayRegistrado(resultado.dados.tab_id);
    } else if (resultado.dados?.tab_id && resultado.ok && cmd.acao !== 'ajuda') {
      const passos = registrarPassoTrilha(resultado.dados.tab_id, descConcluido.resumoCurto);
      await notificarOverlay(resultado.dados.tab_id, {
        estado: 'concluido',
        acao: cmd.acao,
        titulo: descConcluido.titulo,
        contexto: descConcluido.subtitulo,
        detalhe: descConcluido.detalhe,
        passos,
      });
    } else if (!resultado.ok && cmd.acao !== 'fechar_aba') {
      const tabIdErro =
        resultado.dados?.tab_id ??
        (Number.isInteger(cmd.parametros?.tabId)
          ? cmd.parametros.tabId
          : Number.isInteger(cmd.parametros?.tab_id)
            ? cmd.parametros.tab_id
            : null);
      if (tabIdErro) {
        const descErro = descreverAcaoOverlay({
          acao: cmd.acao,
          params: cmd.parametros,
          contexto: cmd.contexto,
          fase: 'erro',
          erro: resultado.erro,
        });
        await notificarOverlay(tabIdErro, {
          estado: 'erro',
          acao: cmd.acao,
          titulo: descErro.titulo,
          contexto: descErro.subtitulo,
          detalhe: descErro.detalhe,
        });
      }
    }

    return { revogado: false, resultado };
  }

  /** Executa uma única iteração de long-poll (com guarda opcional por geração). */
  async function passoPoll(esperaMs = 25_000, geracao = null) {
    const geracaoObsoleta = () => geracao !== null && pollGeracaoAtiva !== geracao;
    if (geracaoObsoleta()) {
      return { continuar: false, motivo: 'obsoleto' };
    }

    const cfg = await armazenamento.lerConfig();
    if (geracaoObsoleta()) {
      return { continuar: false, motivo: 'obsoleto' };
    }
    if (!cfg.url_base || !cfg.token) {
      await armazenamento.salvarEstadoSessao({ estado_conexao: 'desconectado' });
      return { continuar: false, motivo: 'desconectado' };
    }
    if (cfg.pausada) {
      await armazenamento.salvarEstadoSessao({ estado_conexao: 'pausado' });
      return { continuar: false, motivo: 'pausado' };
    }

    const pulso = await coletarPulso(esperaMs);
    if (geracaoObsoleta()) {
      return { continuar: false, motivo: 'obsoleto' };
    }

    const chaveAbort = geracao !== null ? geracao : ++pollGeracao;
    const ctrlAbort = new AbortController();
    pollAbortsPorGeracao.set(chaveAbort, ctrlAbort);
    pollUltimoInicioEm = Date.now();

    let res;
    try {
      res = await protocolo.poll({
        urlBase: cfg.url_base,
        token: cfg.token,
        pulso,
        signal: ctrlAbort.signal,
        timeoutMs: timeoutFetchPollMs ?? undefined,
      });
    } catch (err) {
      if (err?.name === 'AbortError' || geracaoObsoleta()) {
        return { continuar: false, motivo: 'abortado' };
      }
      const motivo = err?.name === 'TimeoutError' ? 'timeout' : 'rede';
      await armazenamento.salvarEstadoSessao({
        estado_conexao: 'erro',
        ultimo_erro: String(err?.message || 'Sem conexão com o servidor.'),
      });
      notificarPainel();
      return { continuar: true, esperar_backoff: true, motivo };
    } finally {
      if (pollAbortsPorGeracao.get(chaveAbort) === ctrlAbort) {
        pollAbortsPorGeracao.delete(chaveAbort);
      }
    }

    if (geracaoObsoleta()) {
      return { continuar: false, motivo: 'obsoleto' };
    }

    if (!res.ok) {
      if (res.revogado) {
        await tratarRevogacao(res.erro?.mensagem);
        return { continuar: false, motivo: 'revogado' };
      }
      await armazenamento.salvarEstadoSessao({
        estado_conexao: 'erro',
        ultimo_erro: res.erro?.mensagem || 'Falha temporária no servidor.',
      });
      notificarPainel();
      return { continuar: true, esperar_backoff: true, motivo: 'erro_http' };
    }

    backoffMs = 1_000;

    // C7-21.2: substituição limpa sem disputar sessão com a nova conexão
    if (res.substituido) {
      await armazenamento.salvarEstadoSessao({
        estado_conexao: 'substituido',
        ultimo_erro: 'Esta conexão foi substituída por outra janela do Chrome.',
        versao_disponivel: res.versao_disponivel,
        atualizar: res.atualizar,
        atividade: null,
      });
      notificarPainel();
      return { continuar: false, motivo: 'substituido' };
    }

    if (pulso.ajuda_limpa_em && ajudaLimpaPendenteEm === pulso.ajuda_limpa_em) {
      ajudaLimpaPendenteEm = null;
    }
    await armazenamento.salvarEstadoSessao({
      estado_conexao: 'conectado',
      ultimo_erro: '',
      versao_disponivel: res.versao_disponivel,
      atualizar: res.atualizar,
    });
    if (res.config_servidor) {
      await sincronizarConfigServidorSeMudou(res.config_servidor);
    }
    await sincronizarAjudaServidor(res.ajuda ?? null, cfg);
    notificarPainel();

    for (const cmd of res.comandos) {
      if (geracaoObsoleta()) return { continuar: false, motivo: 'obsoleto' };
      const cfgAtual = await armazenamento.lerConfig();
      if (cfgAtual.pausada || !cfgAtual.token || geracaoObsoleta()) break;
      const r = await processarComandoRecebido(cmd, cfgAtual);
      if (r.revogado) return { continuar: false, motivo: 'revogado' };
    }

    return { continuar: true, motivo: 'ok' };
  }

  function aguardarBackoff(ms) {
    return new Promise((resolve) => {
      aguardandoBackoff = true;
      resolverBackoff = resolve;
      timerBackoff = setTimeout(() => {
        timerBackoff = null;
        resolverBackoff = null;
        aguardandoBackoff = false;
        resolve();
      }, ms);
      if (timerBackoff && typeof timerBackoff.unref === 'function') timerBackoff.unref();
    });
  }

  /**
   * Inicia loop de long-poll marcando a geração ANTES do primeiro `await` (elimina corrida
   * entre partida do Service Worker e alarme keep-alive).
   */
  async function iniciarLoopPoll(esperaMs = 25_000) {
    if (pollGeracaoAtiva !== 0) return false;
    const minhaGeracao = ++pollGeracao;
    pollGeracaoAtiva = minhaGeracao;
    pollUltimoInicioEm = Date.now();

    try {
      const cfg = await armazenamento.lerConfig();
      if (pollGeracaoAtiva !== minhaGeracao || !cfg.url_base || !cfg.token || cfg.pausada) {
        return false;
      }
      while (pollGeracaoAtiva === minhaGeracao) {
        let passo;
        try {
          passo = await passoPoll(esperaMs, minhaGeracao);
        } catch (err) {
          if (pollGeracaoAtiva !== minhaGeracao) break;
          await armazenamento
            .salvarEstadoSessao({
              estado_conexao: 'erro',
              ultimo_erro: String(err?.message || 'Falha temporária no ciclo de conexão.'),
            })
            .catch(() => {});
          notificarPainel();
          passo = { continuar: true, esperar_backoff: true, motivo: 'excecao' };
        }
        if (!passo.continuar || pollGeracaoAtiva !== minhaGeracao) break;
        if (passo.esperar_backoff) {
          await aguardarBackoff(backoffMs);
          backoffMs = Math.min(MAX_BACKOFF_MS, backoffMs * 2);
        }
      }
      return true;
    } finally {
      if (pollGeracaoAtiva === minhaGeracao) {
        pollGeracaoAtiva = 0;
        pollUltimoInicioEm = 0;
      }
    }
  }

  /**
   * Watchdog de conexão (MV3): reinicia o long-poll se ele parou ou ficou travado
   * acima do limiar (ex.: suspensão do PC, troca de rede ou stream HTTP/2 órfão).
   */
  async function garantirPollVivo(esperaMs = 25_000, { forcar = false } = {}) {
    const cfg = await armazenamento.lerConfig();
    if (!cfg.url_base || !cfg.token || cfg.pausada) return false;

    const limiarTravado =
      typeof limiarPollTravadoMs === 'number' && Number.isFinite(limiarPollTravadoMs) && limiarPollTravadoMs > 0
        ? limiarPollTravadoMs
        : Math.max(25_000, esperaMs + 25_000);

    const limiarCmdTravado =
      typeof limiarComandoTravadoMs === 'number' && Number.isFinite(limiarComandoTravadoMs) && limiarComandoTravadoMs > 0
        ? limiarComandoTravadoMs
        : LIMIAR_COMANDO_TRAVADO_MS;

    if (pollGeracaoAtiva !== 0) {
      const idadeMs = pollUltimoInicioEm > 0 ? Date.now() - pollUltimoInicioEm : 0;
      const idadeCmdMs = executandoComando && comandoIniciadoEm > 0 ? Date.now() - comandoIniciadoEm : 0;
      const comandoTravado = executandoComando && idadeCmdMs > limiarCmdTravado;
      if (forcar || comandoTravado || (!executandoComando && idadeMs > limiarTravado)) {
        if (comandoTravado) {
          comandoExecucaoSeq++;
          executandoComando = false;
          comandoIniciadoEm = 0;
          await armazenamento.salvarEstadoSessao({ atividade: null }).catch(() => {});
        }
        interromperPoll();
        backoffMs = 1_000;
      } else {
        return false;
      }
    }

    if (!forcar) {
      const rt = await armazenamento.lerEstadoSessao();
      if (rt.estado_conexao === 'substituido') return false;
    } else {
      await armazenamento.salvarEstadoSessao({ estado_conexao: 'conectado', ultimo_erro: '' });
      notificarPainel();
    }

    iniciarLoopPoll(esperaMs).catch(() => {});
    return true;
  }

  let promessaAlarmeKeepalive = null;

  async function garantirAlarmeKeepalive() {
    if (promessaAlarmeKeepalive) return promessaAlarmeKeepalive;
    promessaAlarmeKeepalive = (async () => {
      const alarms = chromeApi?.alarms;
      if (!alarms || typeof alarms.create !== 'function') return;
      try {
        if (typeof alarms.get === 'function') {
          const existente = await alarms.get(ALARME_PULSO);
          if (existente) return;
        }
        await alarms.create(ALARME_PULSO, { periodInMinutes: ALARME_PERIODO_MIN });
      } catch {
        try {
          await alarms.create(ALARME_PULSO, { periodInMinutes: 1 });
        } catch {
          // ignora ambientes mínimos de teste
        }
      }
    })().finally(() => {
      promessaAlarmeKeepalive = null;
    });
    return promessaAlarmeKeepalive;
  }

  const convitesEmVoo = new Set();

  async function mostrarBadgePareamento(ok) {
    try {
      const action = chromeApi?.action;
      if (!action || typeof action.setBadgeText !== 'function') return;
      if (typeof action.setBadgeBackgroundColor === 'function') {
        await action.setBadgeBackgroundColor({ color: ok ? '#0a7955' : '#8f0014' });
      }
      if (typeof action.setBadgeTextColor === 'function') {
        await action.setBadgeTextColor({ color: '#ffffff' });
      }
      await action.setBadgeText({ text: ok ? 'OK' : '!' });
      if (typeof setTimeout === 'function') {
        setTimeout(() => {
          Promise.resolve(action.setBadgeText({ text: '' })).catch(() => {});
        }, 4_000);
      }
    } catch {
      // Badge é opcional.
    }
  }

  async function notificarAbaPareamento(tabId, detalhe) {
    if (!Number.isInteger(tabId) || tabId <= 0) return;
    try {
      await chromeApi?.scripting?.executeScript?.({
        target: { tabId },
        func: (info) => {
          if (location.hash.startsWith('#corppane-chrome:')) {
            history.replaceState(null, '', location.pathname + location.search);
          }
          window.dispatchEvent(new CustomEvent('corppane-extensao-conectada', { detail: info }));
        },
        args: [detalhe],
      });
    } catch {
      // Aba fechada ou restrita.
    }
  }

  async function limparFragmentoConvite(tabId) {
    if (!Number.isInteger(tabId) || tabId <= 0) return;
    try {
      await chromeApi?.scripting?.executeScript?.({
        target: { tabId },
        func: () => {
          if (location.hash.startsWith('#corppane-chrome:')) {
            history.replaceState(null, '', location.pathname + location.search);
          }
        },
      });
    } catch {
      // Aba fechada ou restrita.
    }
  }

  async function tratarUrlConviteAba(tabId, url) {
    const bruto = typeof url === 'string' ? url.trim() : '';
    const idxHash = bruto.indexOf('#corppane-chrome:');
    if (idxHash < 0) return { ok: false, ignorado: true, motivo: 'sem_convite' };
    if (convitesEmVoo.has(bruto)) return { ok: false, ignorado: true, motivo: 'em_voo' };

    const cfgAtual = await armazenamento.lerConfig();
    if (cfgAtual?.token && cfgAtual?.url_base) {
      return { ok: false, ignorado: true, motivo: 'ja_conectado' };
    }

    convitesEmVoo.add(bruto);
    try {
      const verif = await parsearEVerificarConvite(bruto);
      if (!verif.ok) {
        await limparFragmentoConvite(tabId);
        await notificarAbaPareamento(tabId, { ok: false, codigo: verif.codigo, erro: verif.erro });
        await mostrarBadgePareamento(false);
        return { ok: false, erro: { status: 400, codigo: verif.codigo, mensagem: verif.erro } };
      }

      await limparFragmentoConvite(tabId);
      const res = await parear({ convite: bruto });
      if (res.ok) {
        await notificarAbaPareamento(tabId, { ok: true, nome: verif.nomeSugerido || '' });
        await mostrarBadgePareamento(true);
        notificarPainel();
      } else {
        await notificarAbaPareamento(tabId, {
          ok: false,
          codigo: res.erro?.codigo || 'extensao.parear_falhou',
          erro: res.erro?.mensagem || 'Não foi possível conectar a extensão.',
        });
        await mostrarBadgePareamento(false);
      }
      return res;
    } finally {
      convitesEmVoo.delete(bruto);
    }
  }

  async function parear({ convite = '', urlBase = '', codigo = '', nome = '' }) {
    let urlFinal = String(urlBase || '').trim();
    let codFinal = String(codigo || '').trim();
    let nomeFinal = String(nome || '').trim();
    let chaveServ = '';

    const brutoConvite =
      typeof convite === 'string' && convite.trim()
        ? convite.trim()
        : pareceConviteCripto(codFinal)
          ? codFinal
          : '';
    if (brutoConvite) {
      const verif = await parsearEVerificarConvite(brutoConvite);
      if (!verif.ok) {
        return {
          ok: false,
          revogado: false,
          erro: { status: 400, codigo: verif.codigo, mensagem: verif.erro },
        };
      }
      urlFinal = verif.urlBase;
      codFinal = verif.codigo;
      chaveServ = verif.chaveServidorB64;
      if (!nomeFinal && verif.nomeSugerido) nomeFinal = verif.nomeSugerido;
    }

    const nonceExtensao = gerarNonceExtensao();
    const res = await protocolo.parear({
      urlBase: urlFinal,
      codigo: codFinal,
      nome: nomeFinal,
      versao: VERSAO_EXTENSAO,
      navegador: detectarNavegador(),
      nonceExtensao,
      chaveServidor: chaveServ || null,
    });
    if (!res.ok) {
      // Em /parear, 401 significa código inválido/expirado (revogado === false).
      // Somente 409 extensao.sessao_revogada ou extensao.token_revogado marcam revogação.
      if (res.revogado) {
        await tratarRevogacao(res.erro?.mensagem);
      }
      return res;
    }
    interromperPoll();
    const modoInicial = ['todas', 'grupo', 'aprovar'].includes(res.sessao?.modo) ? res.sessao.modo : 'todas';
    await armazenamento.salvarConfig({
      url_base: urlFinal.replace(/\/+$/, ''),
      token: res.token,
      chave_servidor: res.chave_servidor || chaveServ || '',
      sessao: res.sessao,
      modo: modoInicial,
      pausada: false,
    });
    await armazenamento.salvarEstadoSessao({
      estado_conexao: 'conectado',
      ultimo_erro: '',
      aviso_aprovacao: '',
      ajuda: null,
    });
    notificarPainel();
    if (autoPoll) iniciarLoopPoll().catch(() => {});
    // Nunca devolve o token cru nas respostas para o Side Panel.
    return { ok: true, sessao: res.sessao, reutilizou: res.reutilizou };
  }

  async function abrirMuse() {
    try {
      const abas = (await chromeApi.tabs.query({})) || [];
      const existente = abas.find((t) => ehUrlMuse(t.url || ''));
      if (existente?.id) {
        await chromeApi.tabs.update(existente.id, { active: true });
        if (typeof existente.windowId === 'number' && chromeApi.windows?.update) {
          await chromeApi.windows.update(existente.windowId, { focused: true }).catch(() => {});
        }
        return { ok: true, tab_id: existente.id, reutilizada: true };
      }
      const nova = await chromeApi.tabs.create({ url: URL_MUSE_INICIAL, active: true });
      await executor.garantirGrupoRoxo(nova.id);
      return { ok: true, tab_id: nova.id, reutilizada: false };
    } catch (err) {
      return { ok: false, erro: { mensagem: String(err?.message || err || 'Não foi possível abrir a Muse AI.') } };
    }
  }

  async function limparLogMuse() {
    await armazenamento.limparLogAprovacoesMuse?.();
    notificarPainel();
    return { ok: true };
  }

  function ehUrlMuseOuSubdominio(url) {
    return /^https:\/\/(?:[^/]+\.)?muse\.ai(?:\/|$)/i.test(String(url || '').trim());
  }

  async function persistirESincronizarCotaMuse(cotaBruta, tabId = null) {
    const cota = normalizarCotaMuse(cotaBruta);
    if (!cota) {
      return {
        ok: false,
        motivo: 'cota_nao_detectada',
        mensagem: 'Nenhuma cota detectada na aba muse.ai. Recarregue a aba muse.ai (F5) ou abra a página de uso e tente novamente.',
      };
    }

    try {
      await armazenamento.salvarCotaMuseCache?.(cota);
      notificarPainel();
    } catch (err) {
      return {
        ok: false,
        motivo: 'erro_persistencia',
        mensagem: String(err?.message || err || 'Falha ao salvar a cota do Muse AI localmente.'),
      };
    }

    const cfg = await armazenamento.lerConfig();
    let servidorSincronizado = false;
    if (cfg.url_base && cfg.token) {
      if (pollGeracaoAtiva === 0) {
        try {
          const pulso = await coletarPulso(50);
          const syncRes = await protocolo.poll({
            urlBase: cfg.url_base,
            token: cfg.token,
            pulso,
          });
          if (!syncRes.ok) {
            if (syncRes.revogado) {
              await tratarRevogacao(syncRes.erro?.mensagem);
            }
            return {
              ok: false,
              motivo: 'erro_servidor',
              cota,
              tab_id: tabId,
              mensagem: syncRes.erro?.mensagem || 'Falha ao sincronizar com o servidor CorpPane.',
            };
          }
          servidorSincronizado = true;
        } catch (err) {
          return {
            ok: false,
            motivo: 'erro_servidor',
            cota,
            tab_id: tabId,
            mensagem: String(err?.message || err || 'Falha de rede ao sincronizar com o servidor CorpPane.'),
          };
        }
      } else {
        servidorSincronizado = true;
      }
    }

    return {
      ok: true,
      cota,
      tab_id: tabId,
      servidor_sincronizado: servidorSincronizado,
    };
  }

  async function sincronizarCotaMuse() {
    let abas = [];
    try {
      abas = (await chromeApi.tabs.query({ url: ['https://muse.ai/*', 'https://*.muse.ai/*'] })) || [];
    } catch {
      abas = (await chromeApi.tabs.query({})) || [];
    }
    const abasMuse = abas.filter((t) => t?.id && ehUrlMuseOuSubdominio(t.url || ''));
    const abaMuse = abasMuse.find((t) => t.active) || abasMuse[0] || null;
    if (!abaMuse) {
      return {
        ok: false,
        motivo: 'sem_aba_muse',
        mensagem: 'Abra muse.ai em uma aba logada para sincronizar a cota.',
      };
    }

    let respExtracao = null;
    let precisaFallback = false;
    try {
      respExtracao = await chromeApi.tabs.sendMessage(abaMuse.id, { tipo: 'ORQ_MUSE_EXTRAIR_AGORA' });
      if (!respExtracao?.cota) {
        precisaFallback = true;
      }
    } catch {
      precisaFallback = true;
    }

    let cotaBruta = respExtracao?.cota || null;
    if (precisaFallback) {
      if (!chromeApi?.scripting?.executeScript) {
        return {
          ok: false,
          motivo: 'falha_extracao',
          mensagem: 'Não foi possível extrair a cota da aba muse.ai.',
        };
      }
      try {
        const execRes = await chromeApi.scripting.executeScript({
          target: { tabId: abaMuse.id },
          world: 'MAIN',
          func: fnMuseExtrairCotaMain,
          args: [],
        });
        const resultado = execRes?.[0]?.result;
        cotaBruta = resultado?.cota || (resultado && typeof resultado.percent_used === 'number' ? resultado : null);
      } catch (err) {
        return {
          ok: false,
          motivo: 'falha_extracao',
          mensagem: String(err?.message || err || 'Não foi possível acessar a aba muse.ai para ler a cota.'),
        };
      }
    }

    return persistirESincronizarCotaMuse(cotaBruta, abaMuse.id);
  }

  async function pausar() {
    await armazenamento.salvarConfig({ pausada: true });
    interromperPoll();
    await cancelarTodasAprovacoes('pausado');
    await armazenamento.salvarEstadoSessao({ estado_conexao: 'pausado', atividade: null });
    await garantirOverlaysRestaurados();
    for (const tabId of [...ultimosOverlaysPorAba.keys()]) {
      await notificarOverlay(tabId, { estado: 'pausado' });
    }
    notificarPainel();
  }

  async function retomar() {
    const cfg = await armazenamento.salvarConfig({ pausada: false });
    if (cfg.token && cfg.url_base) {
      await armazenamento.salvarEstadoSessao({ estado_conexao: 'conectado', ultimo_erro: '' });
      await garantirOverlaysRestaurados();
      for (const tabId of [...ultimosOverlaysPorAba.keys()]) {
        await notificarOverlay(tabId, {
          estado: 'concluido',
          contexto: `${PRODUTO} retomado. Aguardando próximo passo.`,
        });
      }
      notificarPainel();
      if (autoPoll) iniciarLoopPoll().catch(() => {});
    }
  }

  async function pararTudo() {
    await armazenamento.salvarConfig({ pausada: true });
    interromperPoll();
    await cancelarTodasAprovacoes('parado');
    await executor.desanexarTodosDebuggers();
    await armazenamento.salvarEstadoSessao({ estado_conexao: 'pausado', atividade: null, ajuda: null });
    await garantirOverlaysRestaurados();
    for (const tabId of [...ultimosOverlaysPorAba.keys()]) {
      await notificarOverlay(tabId, { estado: 'pausado' });
    }
    notificarPainel();
  }

  async function desconectar() {
    interromperPoll();
    await cancelarTodasAprovacoes('desconectado');
    await executor.desanexarTodosDebuggers();
    await removerTodosOverlays();
    await armazenamento.limparSessao('desconectado', '');
    notificarPainel();
  }

  /** Atualiza exclusivamente preferências editáveis pelo Side Panel (nunca url_base/token/sessao/pausada). */
  async function atualizarConfig(parcial) {
    const filtrado = filtrarPreferenciasPainel(parcial);
    const proximo = await armazenamento.salvarConfig(filtrado);
    await liberarAprovacoesCompativeis(proximo);
    notificarPainel();
    return configParaPainel(proximo);
  }

  function obterPilhaCitacoes(runtime) {
    if (Array.isArray(runtime?.citacoes_pendentes) && runtime.citacoes_pendentes.length > 0) {
      return runtime.citacoes_pendentes;
    }
    return runtime?.citacao_pendente ? [runtime.citacao_pendente] : [];
  }

  async function blobParaDataUrl(blob) {
    const buf = await blob.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let bin = '';
    const bloco = 0x8000;
    for (let i = 0; i < bytes.length; i += bloco) {
      bin += String.fromCharCode(...bytes.subarray(i, i + bloco));
    }
    return `data:${blob.type || 'image/png'};base64,${btoa(bin)}`;
  }

  async function capturarPrintRecortado(aba, rect = null) {
    if (!aba?.id || typeof chromeApi?.tabs?.captureVisibleTab !== 'function') return null;
    try {
      const dataUrl = await chromeApi.tabs.captureVisibleTab(aba.windowId, { format: 'png' });
      if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:image/')) return null;
      if (typeof OffscreenCanvas !== 'function' || typeof createImageBitmap !== 'function' || typeof fetch !== 'function') {
        const bytes = Math.round((dataUrl.length * 3) / 4);
        return bytes <= 2_400_000 ? { base64: dataUrl, bytes } : null;
      }
      const resp = await fetch(dataUrl);
      const blobOrig = await resp.blob();
      const bmp = await createImageBitmap(blobOrig);
      try {
        let sx = 0, sy = 0, sw = bmp.width, sh = bmp.height;
        if (rect && rect.width >= 4 && rect.height >= 4 && rect.vw >= 1 && rect.vh >= 1) {
          const escX = bmp.width / rect.vw;
          const escY = bmp.height / rect.vh;
          const padX = Math.round(12 * escX);
          const padY = Math.round(12 * escY);
          sx = Math.max(0, Math.floor(rect.x * escX) - padX);
          sy = Math.max(0, Math.floor(rect.y * escY) - padY);
          const dir = Math.min(bmp.width, Math.ceil((rect.x + rect.width) * escX) + padX);
          const baixo = Math.min(bmp.height, Math.ceil((rect.y + rect.height) * escY) + padY);
          sw = Math.max(1, dir - sx);
          sh = Math.max(1, baixo - sy);
        }
        const escala = sw > 1600 ? 1600 / sw : 1;
        const dw = Math.max(1, Math.round(sw * escala));
        const dh = Math.max(1, Math.round(sh * escala));
        const canvas = new OffscreenCanvas(dw, dh);
        const ctx = canvas.getContext('2d');
        if (!ctx) return null;
        ctx.drawImage(bmp, sx, sy, sw, sh, 0, 0, dw, dh);
        let blobOut = await canvas.convertToBlob({ type: 'image/png' });
        if (blobOut.size > 900 * 1024) blobOut = await canvas.convertToBlob({ type: 'image/jpeg', quality: 0.88 });
        if (blobOut.size > 2_000_000) blobOut = await canvas.convertToBlob({ type: 'image/jpeg', quality: 0.72 });
        if (blobOut.size > 2_200_000) return null;
        return { base64: await blobParaDataUrl(blobOut), bytes: blobOut.size };
      } finally {
        bmp.close?.();
      }
    } catch {
      return null;
    }
  }

  async function adicionarCitacaoNaPilha(citacaoNorm, tabId) {
    const runtime = await armazenamento.lerEstadoSessao();
    const atual = obterPilhaCitacoes(runtime);
    const id = citacaoNorm.id || gerarIdCitacao();
    const novoItem = { ...citacaoNorm, id, tab_id: tabId };
    const prox = [...atual, novoItem].slice(-LIMITES_CITACAO.MAX_CITACOES);
    await armazenamento.salvarEstadoSessao({
      citacao_selecionando: null,
      citacoes_pendentes: prox,
      citacao_pendente: novoItem,
      aviso_citacao: '',
    });
    notificarPainel();
    return novoItem;
  }

  async function enviarCaixa({
    pedido,
    incluirTexto = true,
    incluirPrint = false,
    funcionarioSlug = null,
    citacao: escolhaCitacao = null,
    citacoes: overridesCitacoes = null,
    modo = null,
  }) {
    const cfg = await armazenamento.lerConfig();
    if (!cfg.url_base || !cfg.token) {
      return { ok: false, erro: { mensagem: 'Conecte a extensão antes de enviar para a Caixa.' } };
    }
    const ativas = (await chromeApi.tabs.query({ active: true, currentWindow: true })) || [];
    const aba = ativas[0] || null;
    let titulo = aba?.title || '';
    let url = aba?.url || '';
    let selecao = null;
    let textoPagina = null;

    const runtime = await armazenamento.lerEstadoSessao();
    const pilha = obterPilhaCitacoes(runtime);
    const usarCitacoes =
      (Array.isArray(overridesCitacoes) && pilha.length > 0) ||
      (escolhaCitacao && typeof escolhaCitacao === 'object' && pilha.length > 0);
    const pendente = usarCitacoes ? pilha[pilha.length - 1] : null;
    let abaDiferente = false;
    if (pendente) {
      abaDiferente = !aba?.id || aba.id !== pendente.tab_id;
      if (abaDiferente) {
        incluirTexto = false;
        incluirPrint = false;
      }
    }

    if (aba?.id && incluirTexto) {
      const lido = await executor.executarComando({
        id: 0,
        acao: 'ler',
        parametros: { tabId: aba.id, max_chars: 14_000 },
        contexto: '',
      });
      if (lido.ok && lido.dados) {
        titulo = lido.dados.titulo || titulo;
        url = lido.dados.url || url;
        selecao = lido.dados.selecao || null;
        textoPagina = lido.dados.texto || null;
      }
    }

    const modoFinal = modo === 'enviar' ? 'enviar' : modo === 'rascunho' ? 'rascunho' : null;
    const imagens = [];

    if (usarCitacoes && pilha.length > 0) {
      titulo = pendente.titulo || titulo;
      url = pendente.url || url;
      const mapaOv = {};
      if (Array.isArray(overridesCitacoes)) {
        for (const ov of overridesCitacoes) {
          if (ov && typeof ov === 'object' && typeof ov.id === 'string') mapaOv[ov.id] = ov;
        }
      } else if (escolhaCitacao && typeof escolhaCitacao === 'object') {
        const alvoId = typeof escolhaCitacao.id === 'string' ? escolhaCitacao.id : pendente.id;
        const ovUnico = {
          texto: typeof escolhaCitacao.texto === 'string' ? escolhaCitacao.texto : undefined,
          incluirHtml: escolhaCitacao.incluirHtml !== false,
          incluirPrint: escolhaCitacao.incluirPrint !== false,
        };
        if (alvoId) mapaOv[alvoId] = { ...(mapaOv[alvoId] || {}), ...ovUnico };
        mapaOv.__unico = ovUnico;
      }
      selecao = formatarCitacoesParaEnvio(pilha, mapaOv);
      if (modoFinal === 'enviar') {
        for (let i = 0; i < pilha.length && imagens.length < 4; i += 1) {
          const item = pilha[i];
          const ov = (item.id && mapaOv[item.id]) || (pilha.length === 1 ? mapaOv.__unico : null) || {};
          const querPrint = typeof ov.incluirPrint === 'boolean' ? ov.incluirPrint : item.incluir_print !== false;
          if (querPrint && item.print_base64) {
            const ext = item.print_base64.startsWith('data:image/jpeg') ? 'jpg' : 'png';
            imagens.push({ base64: item.print_base64, nome: `citacao-${i + 1}-${item.tipo || 'elemento'}.${ext}` });
          }
        }
      }
    }

    if (modoFinal === 'enviar' && incluirPrint && imagens.length === 0 && aba?.id) {
      const cap = await capturarPrintRecortado(aba, null);
      if (cap?.base64) {
        const ext = cap.base64.startsWith('data:image/jpeg') ? 'jpg' : 'png';
        imagens.push({ base64: cap.base64, nome: `aba-visivel.${ext}` });
      }
    }

    const printFora = modoFinal !== 'enviar' && Boolean(incluirPrint || imagens.length > 0);
    const res = await protocolo.enviarCaixa({
      urlBase: cfg.url_base,
      token: cfg.token,
      pedido,
      titulo,
      url,
      selecao,
      textoPagina,
      imagens: modoFinal === 'enviar' ? imagens : null,
      funcionarioSlug,
      modo: modoFinal,
    });
    if (!res.ok && res.revogado) await tratarRevogacao(res.erro?.mensagem);
    if (!res.ok) return res;
    let abaAberta = false;
    if (res.destino === 'rascunho' && res.rascunho_url) {
      try {
        await chromeApi.tabs.create({ url: res.rascunho_url, active: true });
        abaAberta = true;
      } catch {}
    }
    const extra = { aba_aberta: abaAberta, print_fora: printFora };
    if (usarCitacoes) {
      await armazenamento.salvarEstadoSessao({ citacoes_pendentes: [], citacao_pendente: null });
      notificarPainel();
      return { ...res, ...extra, citacao_enviada: true, contexto_aba_ignorado: abaDiferente };
    }
    return { ...res, ...extra };
  }

  // ── Citação de trecho, elemento, link, imagem e print ──────────────────────────────

  async function abaAtivaDaJanela() {
    try {
      const ativas = (await chromeApi.tabs.query({ active: true, currentWindow: true })) || [];
      return ativas[0] || null;
    } catch {
      return null;
    }
  }

  async function iniciarCitacao(abaFornecida = null) {
    const cfg = await armazenamento.lerConfig();
    const aba = abaFornecida?.id ? abaFornecida : await abaAtivaDaJanela();
    const recusar = async (codigo, mensagem) => {
      await armazenamento.salvarEstadoSessao({ citacao_selecionando: null, aviso_citacao: mensagem });
      notificarPainel();
      return { ok: false, erro: { codigo: `extensao.citacao_${codigo}`, mensagem } };
    };
    if (!aba?.id) return recusar('sem_aba', MENSAGENS_CITACAO.sem_aba);
    const v = validarUrlCitavel(aba.url || '', cfg.dominios_bloqueados);
    if (!v.ok) return recusar(v.codigo, v.mensagem);

    const anterior = (await armazenamento.lerEstadoSessao()).citacao_selecionando;
    if (anterior?.tab_id && anterior.tab_id !== aba.id) {
      try {
        await chromeApi.tabs.sendMessage(anterior.tab_id, { tipo: 'ORQ_CITAR_COMANDO', comando: 'cancelar' }, { frameId: 0 });
      } catch {}
    }

    const nonce = gerarNonceCitacao();
    await armazenamento.salvarEstadoSessao({
      citacao_selecionando: { tab_id: aba.id, nonce, inicio: Date.now() },
      aviso_citacao: '',
    });
    let resp = null;
    try {
      await chromeApi.scripting.executeScript({ target: { tabId: aba.id, frameIds: [0] }, files: ['content-citar.js'] });
      resp = await chromeApi.tabs.sendMessage(
        aba.id,
        { tipo: 'ORQ_CITAR_INICIAR', nonce, prazo_ms: PRAZO_SELECAO_MS },
        { frameId: 0 },
      );
    } catch {
      resp = null;
    }
    if (!resp?.ok) {
      const codigo = resp?.codigo === 'pagina_restrita' ? 'pagina_restrita' : 'injecao_falhou';
      return recusar(codigo, MENSAGENS_CITACAO[codigo]);
    }
    notificarPainel();
    return { ok: true, tab_id: aba.id };
  }

  async function citarSelecaoAtiva(abaFornecida = null, textoFallback = '') {
    const cfg = await armazenamento.lerConfig();
    const aba = abaFornecida?.id ? abaFornecida : await abaAtivaDaJanela();
    const recusar = async (codigo, mensagem) => {
      await armazenamento.salvarEstadoSessao({ aviso_citacao: mensagem });
      notificarPainel();
      return { ok: false, erro: { codigo: `extensao.citacao_${codigo}`, mensagem } };
    };
    if (!aba?.id) return recusar('sem_aba', MENSAGENS_CITACAO.sem_aba);
    const v = validarUrlCitavel(aba.url || '', cfg.dominios_bloqueados);
    if (!v.ok) return recusar(v.codigo, v.mensagem);

    let texto = String(textoFallback || '').trim();
    let rect = null;
    try {
      const res = await chromeApi.scripting.executeScript({
        target: { tabId: aba.id, frameIds: [0] },
        func: () => {
          const sel = window.getSelection();
          const txt = sel ? String(sel.toString() || '').trim() : '';
          let r = null;
          if (sel && sel.rangeCount > 0) {
            const b = sel.getRangeAt(0).getBoundingClientRect();
            if (b && b.width >= 4 && b.height >= 4) {
              r = {
                x: Math.max(0, Math.round(b.left)),
                y: Math.max(0, Math.round(b.top)),
                width: Math.max(4, Math.round(b.width)),
                height: Math.max(4, Math.round(b.height)),
                vw: Math.max(1, Math.round(window.innerWidth || 1)),
                vh: Math.max(1, Math.round(window.innerHeight || 1)),
                dpr: window.devicePixelRatio || 1,
              };
            }
          }
          return { texto: txt, rect: r };
        },
      });
      const dados = res?.[0]?.result;
      if (dados?.texto) texto = dados.texto;
      if (dados?.rect) rect = dados.rect;
    } catch {}
    if (!texto) return recusar('sem_selecao', MENSAGENS_CITACAO.sem_selecao);

    const cap = await capturarPrintRecortado(aba, rect);
    const cit = normalizarCitacao({
      tipo: 'selecao',
      seletor: 'selecao-texto',
      url: aba.url || '',
      titulo: aba.title || '',
      texto,
      rect,
      print_base64: cap?.base64 || '',
      print_bytes: cap?.bytes || 0,
      incluir_print: Boolean(cap?.base64),
    });
    if (!cit) return recusar('sem_selecao', MENSAGENS_CITACAO.sem_selecao);
    const salvo = await adicionarCitacaoNaPilha(cit, aba.id);
    return { ok: true, citacao: citacaoParaPainel(salvo) };
  }

  async function citarPrintAba(abaFornecida = null) {
    const cfg = await armazenamento.lerConfig();
    const aba = abaFornecida?.id ? abaFornecida : await abaAtivaDaJanela();
    const recusar = async (codigo, mensagem) => {
      await armazenamento.salvarEstadoSessao({ aviso_citacao: mensagem });
      notificarPainel();
      return { ok: false, erro: { codigo: `extensao.citacao_${codigo}`, mensagem } };
    };
    if (!aba?.id) return recusar('sem_aba', MENSAGENS_CITACAO.sem_aba);
    const v = validarUrlCitavel(aba.url || '', cfg.dominios_bloqueados);
    if (!v.ok) return recusar(v.codigo, v.mensagem);
    const cap = await capturarPrintRecortado(aba, null);
    if (!cap?.base64) return recusar('print_falhou', 'Não foi possível capturar o print desta aba.');
    const cit = normalizarCitacao({
      tipo: 'pagina',
      seletor: 'print-aba',
      url: aba.url || '',
      titulo: aba.title || '',
      texto: `Print visível da página: ${aba.title || aba.url || ''}`.trim(),
      print_base64: cap.base64,
      print_bytes: cap.bytes,
      incluir_print: true,
    });
    if (!cit) return recusar('print_falhou', 'Não foi possível preparar o print desta aba.');
    const salvo = await adicionarCitacaoNaPilha(cit, aba.id);
    return { ok: true, citacao: citacaoParaPainel(salvo) };
  }

  async function citarLinkOuImagem({ tipo, linkUrl, srcUrl, texto, aba }) {
    const cfg = await armazenamento.lerConfig();
    const alvoAba = aba?.id ? aba : await abaAtivaDaJanela();
    const urlPagina = alvoAba?.url || linkUrl || srcUrl || '';
    const v = validarUrlCitavel(urlPagina, cfg.dominios_bloqueados);
    if (!v.ok) {
      await armazenamento.salvarEstadoSessao({ aviso_citacao: v.mensagem });
      notificarPainel();
      return { ok: false, erro: { codigo: `extensao.citacao_${v.codigo}`, mensagem: v.mensagem } };
    }
    const alvoUrl = tipo === 'imagem' ? srcUrl || urlPagina : linkUrl || urlPagina;
    const cap = tipo === 'imagem' && alvoAba?.id ? await capturarPrintRecortado(alvoAba, null) : null;
    const cit = normalizarCitacao({
      tipo,
      seletor: tipo === 'imagem' ? 'imagem' : 'link',
      url: urlPagina,
      titulo: alvoAba?.title || '',
      texto:
        tipo === 'imagem'
          ? `Imagem: ${alvoUrl}${texto ? `\n${texto}` : ''}`
          : `Link: ${alvoUrl}${texto ? `\nTexto: ${texto}` : ''}`,
      print_base64: cap?.base64 || '',
      print_bytes: cap?.bytes || 0,
      incluir_print: Boolean(cap?.base64),
    });
    if (!cit) return { ok: false, erro: { codigo: 'extensao.citacao_vazia', mensagem: 'Conteúdo vazio.' } };
    const salvo = await adicionarCitacaoNaPilha(cit, alvoAba?.id || null);
    return { ok: true, citacao: citacaoParaPainel(salvo) };
  }

  async function comandarCitacao(comando) {
    if (!COMANDOS_CITACAO.has(comando)) {
      return { ok: false, erro: { codigo: 'extensao.citacao_comando_invalido', mensagem: 'Comando inválido.' } };
    }
    const sel = (await armazenamento.lerEstadoSessao()).citacao_selecionando;
    if (!sel?.tab_id) {
      return { ok: false, erro: { codigo: 'extensao.citacao_sem_selecao', mensagem: 'Nenhuma seleção aberta.' } };
    }
    let resp = null;
    try {
      resp = await chromeApi.tabs.sendMessage(sel.tab_id, { tipo: 'ORQ_CITAR_COMANDO', comando }, { frameId: 0 });
    } catch {
      resp = null;
    }
    if (!resp && (comando === 'cancelar' || comando === 'confirmar')) {
      await armazenamento.salvarEstadoSessao({ citacao_selecionando: null });
      notificarPainel();
    }
    return { ok: Boolean(resp?.ok) };
  }

  async function receberRetornoCitacao(msg, sender) {
    const recusa = { ok: false, erro: { codigo: 'extensao.remetente_nao_autorizado', mensagem: 'Retorno de citação não esperado.' } };
    const runtime = await armazenamento.lerEstadoSessao();
    const sel = runtime.citacao_selecionando;
    if (!sel || typeof sel.nonce !== 'string' || !sel.tab_id) return recusa;
    if (sender?.tab?.id !== sel.tab_id || sender?.frameId !== 0) return recusa;
    if (typeof msg.nonce !== 'string' || msg.nonce !== sel.nonce) return recusa;
    if (Date.now() - Number(sel.inicio || 0) > PRAZO_SELECAO_MS + FOLGA_PRAZO_CITACAO_MS) {
      await armazenamento.salvarEstadoSessao({ citacao_selecionando: null });
      notificarPainel();
      return recusa;
    }
    if (msg.tipo === 'ORQ_CITACAO_CANCELADA') {
      await armazenamento.salvarEstadoSessao({ citacao_selecionando: null });
      notificarPainel();
      return { ok: true };
    }
    const citacao = normalizarCitacao(msg.citacao);
    if (!citacao) {
      await armazenamento.salvarEstadoSessao({
        citacao_selecionando: null,
        aviso_citacao: 'O trecho escolhido está vazio. Escolha outro.',
      });
      notificarPainel();
      return { ok: false, erro: { codigo: 'extensao.citacao_vazia', mensagem: 'Trecho vazio.' } };
    }
    if (citacao.rect && sender?.tab?.id) {
      const cap = await capturarPrintRecortado(sender.tab, citacao.rect);
      if (cap?.base64) {
        citacao.print_base64 = cap.base64;
        citacao.print_bytes = cap.bytes;
        citacao.incluir_print = true;
      }
    }
    await adicionarCitacaoNaPilha(citacao, sel.tab_id);
    return { ok: true };
  }

  async function removerCitacaoItem(id) {
    const runtime = await armazenamento.lerEstadoSessao();
    const prox = obterPilhaCitacoes(runtime).filter((c) => c.id !== id);
    await armazenamento.salvarEstadoSessao({
      citacoes_pendentes: prox,
      citacao_pendente: prox.length > 0 ? prox[prox.length - 1] : null,
      aviso_citacao: '',
    });
    notificarPainel();
    return { ok: true, total: prox.length };
  }

  async function atualizarCitacaoItem({ id, texto, incluir_html, incluir_print }) {
    const runtime = await armazenamento.lerEstadoSessao();
    let mudou = false;
    const prox = obterPilhaCitacoes(runtime).map((c) => {
      if (c.id !== id) return c;
      mudou = true;
      const copy = { ...c };
      if (typeof texto === 'string') copy.texto = texto.slice(0, LIMITES_CITACAO.TEXTO_CHARS);
      if (typeof incluir_html === 'boolean') copy.incluir_html = incluir_html;
      if (typeof incluir_print === 'boolean') copy.incluir_print = incluir_print;
      return copy;
    });
    if (mudou) {
      await armazenamento.salvarEstadoSessao({
        citacoes_pendentes: prox,
        citacao_pendente: prox[prox.length - 1] || null,
      });
      notificarPainel();
    }
    return { ok: mudou };
  }

  async function descartarCitacao() {
    const sel = (await armazenamento.lerEstadoSessao()).citacao_selecionando;
    if (sel?.tab_id) {
      try {
        await chromeApi.tabs.sendMessage(sel.tab_id, { tipo: 'ORQ_CITAR_COMANDO', comando: 'cancelar' }, { frameId: 0 });
      } catch {}
    }
    await armazenamento.salvarEstadoSessao({
      citacao_selecionando: null,
      citacao_pendente: null,
      citacoes_pendentes: [],
      aviso_citacao: '',
    });
    notificarPainel();
    return { ok: true };
  }

  async function listarEquipe() {
    const cfg = await armazenamento.lerConfig();
    if (!cfg.url_base || !cfg.token) {
      return { ok: false, erro: { mensagem: 'Extensão não conectada.' }, funcionarios: [] };
    }
    const res = await protocolo.listarEquipe({ urlBase: cfg.url_base, token: cfg.token });
    if (!res.ok && res.revogado) {
      await tratarRevogacao(res.erro?.mensagem);
    }
    return res;
  }

  async function obterEstadoCompleto() {
    const cfg = await armazenamento.lerConfig();
    const runtime = await armazenamento.lerEstadoSessao();
    const cotaMuse = (await armazenamento.lerCotaMuseCache?.()) || null;
    const logMuse = (await armazenamento.lerLogAprovacoesMuse?.()) || { hoje: 0, recentes: [] };
    const gatilhosMuse = (await armazenamento.lerGatilhosMuse?.()) || [];
    const pastasMuse = (await armazenamento.lerPastasMuse?.()) || { grupos: [], atribuicoes: {} };
    let abaAtiva = null;
    let abaMuse = null;
    let abasGrupo = 0;
    try {
      const abas = (await chromeApi.tabs.query({})) || [];
      const ativa = abas.find((a) => a.active) || abas[0] || null;
      if (ativa) {
        abaAtiva = { id: ativa.id, titulo: ativa.title || '', url: ativa.url || '' };
      }
      abaMuse = abas.find((a) => ehUrlMuse(a.url || '')) || null;
      if (typeof runtime.grupo_id === 'number') {
        abasGrupo = abas.filter((a) => a.groupId === runtime.grupo_id).length;
      }
    } catch {
      // ambiente sem tabs
    }
    // O nonce da seleção fica só no SW; o painel vê se há seleção aberta e a prévia da citação.
    const pilhaPainel = obterPilhaCitacoes(runtime).map(citacaoParaPainel).filter(Boolean);
    const runtimePainel = {
      ...runtime,
      citacao_selecionando: runtime.citacao_selecionando?.tab_id ? { tab_id: runtime.citacao_selecionando.tab_id } : null,
      citacao_pendente: pilhaPainel.length > 0 ? pilhaPainel[pilhaPainel.length - 1] : null,
      citacoes_pendentes: pilhaPainel,
      aba_painel_preferida: runtime.aba_painel_preferida || null,
    };
    return {
      cfg: configParaPainel(cfg),
      runtime: runtimePainel,
      abaAtiva,
      abasGrupo,
      versao: VERSAO_EXTENSAO,
      muse: {
        aba_aberta: Boolean(abaMuse),
        tab_id: abaMuse?.id ?? null,
        cota: cotaMuse,
        aprovacoes_hoje: logMuse.hoje || 0,
        ultimas_aprovacoes: Array.isArray(logMuse.recentes) ? logMuse.recentes.slice(0, 10) : [],
        gatilhos: gatilhosMuse,
        pastas: pastasMuse,
      },
    };
  }

  async function tratarMensagem(msg, sender) {
    if (!msg || typeof msg !== 'object') {
      return { ok: false, erro: { codigo: 'extensao.mensagem_invalida', mensagem: 'Mensagem inválida.' } };
    }
    const aut = validarRemetenteMensagem(msg, sender);
    if (!aut.ok) return aut;

    switch (msg.tipo) {
      case 'ORQ_OBTER_ESTADO':
        if (autoPoll) garantirPollVivo().catch(() => {});
        return { ok: true, ...(await obterEstadoCompleto()) };
      case 'ORQ_RECONECTAR':
        await garantirPollVivo(25_000, { forcar: true });
        return { ok: true };
      case 'ORQ_PAREAR':
        return parear(msg);
      case 'ORQ_PAUSAR':
        if (sender?.tab?.id) {
          await garantirOverlaysRestaurados();
          if (!ultimosOverlaysPorAba.has(sender.tab.id)) {
            ultimosOverlaysPorAba.set(sender.tab.id, { estado: 'pausado' });
            await persistirOverlaysSessao();
          }
        }
        await pausar();
        return { ok: true };
      case 'ORQ_RETOMAR':
        await retomar();
        return { ok: true };
      case 'ORQ_PARAR':
        if (sender?.tab?.id) {
          await garantirOverlaysRestaurados();
          if (!ultimosOverlaysPorAba.has(sender.tab.id)) {
            ultimosOverlaysPorAba.set(sender.tab.id, { estado: 'pausado' });
            await persistirOverlaysSessao();
          }
        }
        await pararTudo();
        return { ok: true };
      case 'ORQ_DESCONECTAR':
        await desconectar();
        return { ok: true };
      case 'ORQ_SALVAR_CONFIG':
        return { ok: true, cfg: await atualizarConfig(msg.parcial || {}) };
      case 'ORQ_RESOLVER_APROVACAO':
        return { ok: await resolverAprovacao(msg.id, msg.decisao) };
      case 'ORQ_LIMPAR_AJUDA':
        return limparAjudaAtiva(aut.origem);
      case 'ORQ_ENVIAR_CAIXA':
        return enviarCaixa(msg);
      case 'ORQ_LISTAR_EQUIPE':
        return listarEquipe();
      case 'ORQ_CITAR_INICIAR':
        return iniciarCitacao();
      case 'ORQ_CITAR_COMANDO':
        return comandarCitacao(String(msg.comando || ''));
      case 'ORQ_CITAR_DESCARTAR':
        return descartarCitacao();
      case 'ORQ_CITAR_SELECAO':
        return citarSelecaoAtiva();
      case 'ORQ_CITAR_PRINT_ABA':
        return citarPrintAba();
      case 'ORQ_CITAR_REMOVER_ITEM':
        return removerCitacaoItem(String(msg.id || ''));
      case 'ORQ_CITAR_ATUALIZAR_ITEM':
        return atualizarCitacaoItem(msg);
      case 'ORQ_LIMPAR_ABA_PREFERIDA':
        await armazenamento.salvarEstadoSessao({ aba_painel_preferida: null });
        return { ok: true };
      case 'ORQ_ABRIR_URL_CAIXA': {
        try {
          const u = new URL(String(msg.url || ''));
          if ((u.protocol === 'https:' || u.protocol === 'http:') && u.pathname === '/caixa') {
            await chromeApi.tabs.create({ url: u.href, active: true });
            return { ok: true };
          }
        } catch {}
        return { ok: false, erro: { mensagem: 'Endereço da Caixa inválido.' } };
      }
      case 'ORQ_ABRIR_MUSE':
        return abrirMuse();
      case 'ORQ_SINCRONIZAR_COTA_MUSE':
        return sincronizarCotaMuse();
      case 'ORQ_MUSE_COTA_EXTRAIDA': {
        if (aut.origem !== 'aba') {
          return { ok: false, erro: { codigo: 'extensao.remetente_nao_autorizado', mensagem: 'Cota Muse só vem da aba muse.ai.' } };
        }
        const cotaLimpa = normalizarCotaMuse(msg.cota);
        if (!cotaLimpa) {
          return { ok: false, motivo: 'cota_invalida', mensagem: 'Dados de cota inválidos.' };
        }
        await armazenamento.salvarCotaMuseCache?.(cotaLimpa);
        notificarPainel();
        return { ok: true, cota: cotaLimpa };
      }
      case 'ORQ_LIMPAR_LOG_MUSE':
        return limparLogMuse();
      case 'ORQ_SALVAR_GATILHOS_MUSE': {
        const gatilhos = await armazenamento.salvarGatilhosMuse(msg.gatilhos);
        notificarPainel();
        return { ok: true, gatilhos };
      }
      case 'ORQ_SALVAR_PASTAS_MUSE': {
        const pastas = await armazenamento.salvarPastasMuse(msg.pastas);
        notificarPainel();
        return { ok: true, pastas };
      }
      case 'ORQ_CITACAO_RESULTADO':
      case 'ORQ_CITACAO_CANCELADA':
        if (aut.origem !== 'aba') {
          return { ok: false, erro: { codigo: 'extensao.remetente_nao_autorizado', mensagem: 'Retorno de citação só vem da aba.' } };
        }
        return receberRetornoCitacao(msg, sender);
      default:
        return { ok: false, erro: { codigo: 'extensao.tipo_desconhecido', mensagem: 'Tipo de mensagem desconhecido.' } };
    }
  }

  function registrarOuvintesChrome() {
    if (!chromeApi) return;

    chromeApi.sidePanel?.setPanelBehavior?.({ openPanelOnActionClick: true })?.catch?.(() => {});

    function registrarMenusContexto() {
      const cm = chromeApi.contextMenus;
      if (!cm?.create) return;
      const criar = () => {
        for (const it of [
          { id: 'corppane_citar_selecao', title: 'Citar trecho selecionado na Caixa', contexts: ['selection'] },
          { id: 'corppane_citar_elemento', title: 'Selecionar elemento para a Caixa', contexts: ['page', 'selection', 'link', 'image'] },
          { id: 'corppane_citar_link', title: 'Citar link na Caixa', contexts: ['link'] },
          { id: 'corppane_citar_imagem', title: 'Citar imagem na Caixa', contexts: ['image'] },
        ]) {
          try { cm.create(it, () => { void chromeApi.runtime?.lastError; }); } catch {}
        }
      };
      if (typeof cm.removeAll === 'function') {
        try { cm.removeAll(criar); } catch { criar(); }
      } else {
        criar();
      }
    }

    function abrirPainelNaCaixa(tab) {
      try {
        if (typeof chromeApi.sidePanel?.open === 'function') {
          if (typeof tab?.windowId === 'number') chromeApi.sidePanel.open({ windowId: tab.windowId }).catch?.(() => {});
          else if (typeof tab?.id === 'number') chromeApi.sidePanel.open({ tabId: tab.id }).catch?.(() => {});
        }
      } catch {}
    }

    registrarMenusContexto();
    chromeApi.contextMenus?.onClicked?.addListener?.((info, tab) => {
      abrirPainelNaCaixa(tab);
      const id = info?.menuItemId;
      (async () => {
        await armazenamento.salvarEstadoSessao({ aba_painel_preferida: 'caixa' });
        notificarPainel();
        if (id === 'corppane_citar_selecao') await citarSelecaoAtiva(tab, info?.selectionText || '');
        else if (id === 'corppane_citar_elemento') await iniciarCitacao(tab);
        else if (id === 'corppane_citar_link') await citarLinkOuImagem({ tipo: 'link', linkUrl: info?.linkUrl || '', texto: info?.selectionText || '', aba: tab });
        else if (id === 'corppane_citar_imagem') await citarLinkOuImagem({ tipo: 'imagem', srcUrl: info?.srcUrl || '', texto: info?.selectionText || '', aba: tab });
      })().catch(() => {});
    });

    chromeApi.commands?.onCommand?.addListener?.((comando, tab) => {
      if (comando !== 'citar-elemento') return;
      abrirPainelNaCaixa(tab);
      (async () => {
        await armazenamento.salvarEstadoSessao({ aba_painel_preferida: 'caixa' });
        notificarPainel();
        await iniciarCitacao(tab);
      })().catch(() => {});
    });

    chromeApi.runtime?.onMessage?.addListener((msg, sender, sendResponse) => {
      tratarMensagem(msg, sender)
        .then((res) => sendResponse(res))
        .catch((err) => sendResponse({ ok: false, erro: { mensagem: String(err?.message || err) } }));
      return true;
    });

    chromeApi.debugger?.onEvent?.addListener((source, method, params) => {
      executor.registrarEventoDebugger(source, method, params);
    });

    chromeApi.debugger?.onDetach?.addListener((source) => {
      executor.aoDesanexarDebugger(source);
    });

    chromeApi.tabs?.onUpdated?.addListener((tabId, changeInfo, tab) => {
      const urlConvite = changeInfo?.url || (changeInfo?.status === 'complete' ? tab?.url : '');
      if (typeof urlConvite === 'string' && urlConvite.includes('#corppane-chrome:')) {
        tratarUrlConviteAba(tabId, urlConvite).catch(() => {});
      }
      if (changeInfo.status === 'complete') {
        garantirOverlaysRestaurados()
          .then(() => {
            if (ultimosOverlaysPorAba.has(tabId)) {
              const payload = ultimosOverlaysPorAba.get(tabId);
              if (payload?.acao === 'aprovacao' && aprovacoesEmEspera.size === 0) {
                return removerOverlayRegistrado(tabId);
              }
              return notificarOverlay(tabId, payload);
            }
          })
          .catch(() => {});
      }
    });

    chromeApi.tabs?.onRemoved?.addListener((tabId) => {
      removerOverlayRegistrado(tabId).catch(() => {});
      armazenamento
        .lerEstadoSessao()
        .then((rt) => {
          if (rt.citacao_selecionando?.tab_id === tabId) {
            return armazenamento.salvarEstadoSessao({ citacao_selecionando: null }).then(() => notificarPainel());
          }
        })
        .catch(() => {});
    });

    chromeApi.storage?.onChanged?.addListener?.((alteracoes, area) => {
      if (
        area === 'local' &&
        (alteracoes?.[CHAVE_MUSE_APROVACOES_LOG] ||
          alteracoes?.[CHAVE_MUSE_COTA_CACHE] ||
          alteracoes?.[CHAVE_MUSE_GATILHOS] ||
          alteracoes?.[CHAVE_MUSE_PASTAS])
      ) {
        notificarPainel();
      }
    });

    garantirAlarmeKeepalive().catch(() => {});
    chromeApi.alarms?.onAlarm?.addListener((alarme) => {
      if (alarme?.name === ALARME_PULSO) {
        garantirPollVivo().catch(() => {});
      }
    });

    chromeApi.runtime?.onStartup?.addListener?.(() => {
      garantirAlarmeKeepalive().catch(() => {});
      garantirPollVivo().catch(() => {});
    });

    async function injetarPonteMuseEmAbasAbertas() {
      if (!chromeApi?.tabs?.query || !chromeApi?.scripting?.executeScript) return;
      try {
        const abas = (await chromeApi.tabs.query({ url: ['https://muse.ai/*', 'https://*.muse.ai/*'] })) || [];
        for (const aba of abas) {
          if (!aba?.id || !ehUrlMuseOuSubdominio(aba.url || '')) continue;
          await chromeApi.scripting
            .executeScript({ target: { tabId: aba.id }, world: 'MAIN', files: ['content-muse-main.js'] })
            .catch(() => {});
          await chromeApi.scripting
            .executeScript({ target: { tabId: aba.id }, world: 'ISOLATED', files: ['content-muse.js'] })
            .catch(() => {});
        }
      } catch {
        // falha silenciosa em abas restritas ou mocks
      }
    }

    chromeApi.runtime?.onInstalled?.addListener?.(() => {
      garantirAlarmeKeepalive().catch(() => {});
      garantirPollVivo().catch(() => {});
      limparOverlaysOrfaosNoInicio({ removerDomExistente: true }).catch(() => {});
      injetarPonteMuseEmAbasAbertas().catch(() => {});
      registrarMenusContexto();
    });

    if (typeof self !== 'undefined' && typeof self.addEventListener === 'function') {
      self.addEventListener('online', () => {
        backoffMs = 1_000;
        if (aguardandoBackoff) {
          acordarBackoff();
          return;
        }
        garantirPollVivo().catch(() => {});
      });
    }

    limparOverlaysOrfaosNoInicio({ removerDomExistente: false }).catch(() => {});
    iniciarLoopPoll().catch(() => {});
  }

  return {
    armazenamento,
    protocolo,
    executor,
    parear,
    tratarUrlConviteAba,
    passoPoll,
    iniciarLoopPoll,
    garantirPollVivo,
    garantirAlarmeKeepalive,
    interromperPoll,
    pollAtivo: () => pollGeracaoAtiva !== 0,
    geracaoPoll: () => pollGeracaoAtiva,
    pausar,
    retomar,
    pararTudo,
    desconectar,
    atualizarConfig,
    resolverAprovacao,
    enviarCaixa,
    listarEquipe,
    iniciarCitacao,
    citarSelecaoAtiva,
    citarPrintAba,
    citarLinkOuImagem,
    removerCitacaoItem,
    atualizarCitacaoItem,
    comandarCitacao,
    descartarCitacao,
    obterEstadoCompleto,
    tratarMensagem,
    validarRemetenteMensagem,
    registrarOuvintesChrome,
  };
}

// Auto-inicialização somente no Service Worker do Chrome (nunca em imports de teste Node).
if (typeof chrome !== 'undefined' && chrome?.runtime?.id && typeof self !== 'undefined') {
  const controlador = criarControladorExtensao({ chromeApi: chrome, fetchImpl: globalThis.fetch.bind(globalThis) });
  controlador.registrarOuvintesChrome();
}
