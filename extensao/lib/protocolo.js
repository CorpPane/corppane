// Cliente HTTP do protocolo da Extensão Chrome MV3 v0.3 (CADERNO-7 §5 / C7-21..C7-25).
// - Compatível 1:1 com crates/navegadores/src/chrome.rs e rotas /api/v1/conexoes/navegadores/extensao/*.
// - Token `orqchrome:...` trafega EXCLUSIVAMENTE no cabeçalho `Authorization: Bearer ...` (jamais na query).
// - Trata 401 extensao.token_revogado, 409 extensao.sessao_revogada e { substituido: true }.

import { validarUrlBase, sanitizarUrlParaTelemetria } from './dominios.js';
import { verificarProvaServidor } from './convite.js';

export const VERSAO_EXTENSAO = '0.5.8';
export const PREFIXO_TOKEN_CHROME = 'orqchrome:';
export const MAX_PRINT_BYTES = 4 * 1024 * 1024;
export const MAX_PEDIDO_CAIXA_CHARS = 8_000;
export const MAX_CONTEXTO_ABA_CHARS = 18_800;
export const TIMEOUT_REQUISICAO_PADRAO_MS = 20_000;
export const MARGEM_TIMEOUT_POLL_MS = 15_000;

// Falhas da Caixa que a pessoa tem de ver: o servidor sem a ponte com a conversa responde
// 501 `servidor.nao_ligado`, ou aceita com `conversa_id` 0 (hospedeiro nulo). Nada disso é "enviado".
export const MSG_CAIXA_NAO_LIGADA =
  'O envio para a Caixa ainda não está ligado neste servidor. Nada foi enviado a nenhuma conversa.';
export const MSG_CAIXA_SEM_DESTINO =
  'O servidor não tinha conversa de destino para este pedido. Nada chegou a nenhuma conversa.';

export const MSG_RASCUNHO_INVALIDO =
  'O servidor criou o rascunho, mas devolveu um endereço que a extensão não abre. Nada foi enviado.';

/**
 * Endereço do rascunho que o servidor devolve: só `https://<portal>/conversas/nova#rascunho=chrome-<48 hex>`.
 * Qualquer outra forma vira `null` e a extensão não abre aba nenhuma.
 */
export function validarUrlRascunho(url) {
  let u;
  try {
    u = new URL(String(url || ''));
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.search) return null;
  if (u.pathname !== '/conversas/nova' || !/^#rascunho=chrome-[0-9a-f]{48}$/.test(u.hash)) return null;
  return u.href;
}

export const ROTAS_EXTENSAO = Object.freeze({
  parear: '/api/v1/conexoes/navegadores/extensao/parear',
  poll: '/api/v1/conexoes/navegadores/extensao/poll',
  responder: (id) => `/api/v1/conexoes/navegadores/extensao/comandos/${encodeURIComponent(String(id))}/responder`,
  caixa: '/api/v1/conexoes/navegadores/extensao/caixa',
  equipe: '/api/v1/conexoes/navegadores/extensao/equipe',
});

export function normalizarCodigoPareamento(cru) {
  if (typeof cru !== 'string') return null;
  const aparado = cru.trim();
  if (aparado.length === 47 && aparado.slice(0, 4).toUpperCase() === 'CPC-') {
    const corpo = aparado.slice(4);
    if (/^[A-Za-z0-9_-]{43}$/.test(corpo)) return `CPC-${corpo}`;
    return null;
  }
  const limpo = aparado.toUpperCase();
  if (limpo.length < 8 || limpo.length > 24) return null;
  if (!(limpo.startsWith('CHR-') || limpo.startsWith('ORQ-'))) return null;
  if (!/^[A-Z0-9-]+$/.test(limpo)) return null;
  return limpo;
}

export function validarTokenExtensao(token) {
  if (typeof token !== 'string') return false;
  const t = token.trim();
  return t.startsWith(PREFIXO_TOKEN_CHROME) && t.length >= PREFIXO_TOKEN_CHROME.length + 16;
}

export function extrairErroResposta(status, corpo) {
  if (corpo && typeof corpo === 'object') {
    if (corpo.erro && typeof corpo.erro === 'object') {
      return {
        status,
        codigo: typeof corpo.erro.codigo === 'string' ? corpo.erro.codigo : '',
        mensagem: typeof corpo.erro.mensagem === 'string' ? corpo.erro.mensagem : `Erro HTTP ${status}.`,
        pode_repetir: Boolean(corpo.erro.pode_repetir),
      };
    }
    if (typeof corpo.erro === 'string') {
      return {
        status,
        codigo: typeof corpo.codigo === 'string' ? corpo.codigo : '',
        mensagem: corpo.erro,
        pode_repetir: status >= 500 || status === 429,
      };
    }
    if (typeof corpo.mensagem === 'string') {
      return {
        status,
        codigo: typeof corpo.codigo === 'string' ? corpo.codigo : '',
        mensagem: corpo.mensagem,
        pode_repetir: status >= 500 || status === 429,
      };
    }
  }
  return {
    status,
    codigo: '',
    mensagem: `Falha na comunicação com o servidor (HTTP ${status}).`,
    pode_repetir: status >= 500 || status === 429,
  };
}

/**
 * Identifica revogação definitiva que exige limpeza imediata de token e sessão local:
 * - código explícito `extensao.token_revogado` ou `409 extensao.sessao_revogada`;
 * - HTTP 401 em chamada já autenticada com `Bearer orqchrome:...`.
 * Observações:
 * - HTTP 401 em `/parear` (sem token) significa código inválido/expirado, NÃO revogação.
 * - HTTP 409 em `/responder` por replay/comando expirado NÃO revoga a sessão.
 */
export function ehErroRevogacaoSessao(erro, { autenticado = true } = {}) {
  if (!erro) return false;
  if (erro.codigo === 'extensao.token_revogado') return true;
  if (erro.status === 409 && erro.codigo === 'extensao.sessao_revogada') return true;
  if (autenticado && erro.status === 401 && !erro.nao_json) return true;
  return false;
}

/** Estima tamanho em bytes de uma imagem base64 (com ou sem prefixo data URL) antes de enviar. */
export function estimarBytesImagemBase64(b64Cru) {
  if (typeof b64Cru !== 'string') return 0;
  let payload = b64Cru.trim();
  if (payload.startsWith('data:')) {
    const idx = payload.indexOf(',');
    if (idx < 0) return Infinity;
    payload = payload.slice(idx + 1);
  }
  const limpa = payload.replace(/\s+/g, '');
  if (!limpa) return 0;
  const padding = limpa.endsWith('==') ? 2 : limpa.endsWith('=') ? 1 : 0;
  return Math.floor((limpa.length * 3) / 4) - padding;
}

async function lerJsonSeguro(resp) {
  const texto = await resp.text();
  if (!texto) return { jsonValido: false, corpo: null };
  try {
    return { jsonValido: true, corpo: JSON.parse(texto) };
  } catch {
    return { jsonValido: false, corpo: { mensagem: texto.slice(0, 240) } };
  }
}

function montarUrl(urlBase, rota) {
  const v = validarUrlBase(urlBase);
  if (!v.ok) {
    const e = new Error(v.erro);
    e.codigo = 'extensao.url_invalida';
    throw e;
  }
  return `${v.url}${rota}`;
}

function cabecalhosAuth(token) {
  if (!validarTokenExtensao(token)) {
    const e = new Error('Token da extensão ausente ou inválido.');
    e.status = 401;
    e.codigo = 'extensao.token_invalido';
    throw e;
  }
  return {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    Authorization: `Bearer ${token.trim()}`,
  };
}

/** Cria o cliente HTTP da extensão com `fetchImpl` injetável para testes. */
export function criarClienteProtocolo(fetchImpl = globalThis.fetch) {
  async function requisitar({
    urlBase,
    rota,
    metodo = 'POST',
    token = null,
    corpo = null,
    signal = undefined,
    timeoutMs = TIMEOUT_REQUISICAO_PADRAO_MS,
  }) {
    const url = montarUrl(urlBase, rota);
    const headers = token
      ? cabecalhosAuth(token)
      : { 'Content-Type': 'application/json', Accept: 'application/json' };

    let ctrlLocal = null;
    let timerTimeout = null;
    let expirouLocal = false;
    let aoAbortarExterno = null;
    let signalEfetivo = signal;

    if (typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0) {
      ctrlLocal = new AbortController();
      if (signal) {
        if (signal.aborted) {
          ctrlLocal.abort(signal.reason);
        } else {
          aoAbortarExterno = () => ctrlLocal.abort(signal.reason);
          signal.addEventListener('abort', aoAbortarExterno, { once: true });
        }
      }
      timerTimeout = setTimeout(() => {
        expirouLocal = true;
        ctrlLocal.abort();
      }, Math.round(timeoutMs));
      if (timerTimeout && typeof timerTimeout.unref === 'function') timerTimeout.unref();
      signalEfetivo = ctrlLocal.signal;
    }

    const init = {
      method: metodo,
      headers,
      cache: 'no-store',
      credentials: 'omit',
      signal: signalEfetivo,
    };
    if (corpo !== null && metodo !== 'GET') {
      init.body = JSON.stringify(corpo);
    }

    let resp;
    let lido;
    try {
      resp = await fetchImpl(url, init);
      lido = await lerJsonSeguro(resp);
    } catch (err) {
      if (expirouLocal) {
        const e = new Error('Tempo esgotado na comunicação com o servidor.');
        e.name = 'TimeoutError';
        e.codigo = 'extensao.timeout';
        throw e;
      }
      throw err;
    } finally {
      if (timerTimeout) clearTimeout(timerTimeout);
      if (signal && aoAbortarExterno) {
        signal.removeEventListener('abort', aoAbortarExterno);
      }
    }

    const dados = lido.corpo;
    if (!resp.ok) {
      const info = extrairErroResposta(resp.status, dados);
      if (!lido.jsonValido) info.nao_json = true;
      const retryAfter = resp.headers?.get?.('retry-after');
      if (retryAfter) info.retry_after = Number.parseInt(retryAfter, 10) || null;
      return { ok: false, revogado: ehErroRevogacaoSessao(info, { autenticado: Boolean(token) }), erro: info };
    }
    return { ok: true, status: resp.status, dados };
  }

  return {
    async parear({
      urlBase,
      codigo,
      nome = '',
      versao = VERSAO_EXTENSAO,
      navegador = 'Chrome',
      nonceExtensao = null,
      chaveServidor = null,
    }) {
      const codNorm = normalizarCodigoPareamento(codigo);
      if (!codNorm) {
        return {
          ok: false,
          revogado: false,
          erro: {
            status: 400,
            codigo: 'extensao.codigo_invalido',
            mensagem: 'Código ou link de pareamento inválido.',
          },
        };
      }
      const corpo = {
        codigo: codNorm,
        nome: String(nome || '').trim().slice(0, 80),
        versao: String(versao || VERSAO_EXTENSAO).slice(0, 32),
        navegador: String(navegador || 'Chrome').slice(0, 64),
      };
      if (typeof nonceExtensao === 'string' && nonceExtensao.trim()) {
        corpo.nonce_extensao = nonceExtensao.trim();
      }
      const res = await requisitar({
        urlBase,
        rota: ROTAS_EXTENSAO.parear,
        metodo: 'POST',
        corpo,
      });
      if (!res.ok) return res;

      const payload = res.dados?.dados && typeof res.dados.dados === 'object' ? res.dados.dados : res.dados;
      const token = payload?.token;
      const sessao = payload?.sessao;
      if (!validarTokenExtensao(token) || !sessao || typeof sessao !== 'object') {
        return {
          ok: false,
          revogado: false,
          erro: { status: 502, codigo: 'extensao.resposta_invalida', mensagem: 'Resposta de pareamento sem token válido.' },
        };
      }
      const tokenLimpo = token.trim();
      const chaveResposta = typeof payload?.chave_servidor === 'string' ? payload.chave_servidor.trim() : '';
      if (chaveServidor) {
        const prova = typeof payload?.prova_servidor === 'string' ? payload.prova_servidor.trim() : '';
        const chaveBate = chaveResposta === chaveServidor;
        const provaOk =
          chaveBate &&
          Boolean(corpo.nonce_extensao) &&
          Boolean(prova) &&
          (await verificarProvaServidor({
            chaveServidorB64: chaveServidor,
            codigo: codNorm,
            nonceExtensao: corpo.nonce_extensao,
            token: tokenLimpo,
            provaServidorB64: prova,
          }));
        if (!provaOk) {
          return {
            ok: false,
            revogado: false,
            erro: {
              status: 502,
              codigo: 'extensao.prova_servidor_invalida',
              mensagem: 'A assinatura do servidor não confere com o link de conexão. Pareamento abortado.',
            },
          };
        }
      }
      return {
        ok: true,
        token: tokenLimpo,
        sessao,
        reutilizou: Boolean(payload.reutilizou),
        chave_servidor: chaveResposta || chaveServidor || '',
      };
    },

    async poll({ urlBase, token, pulso = {}, signal = undefined, timeoutMs = undefined }) {
      const esperaBruta = Number(pulso.espera_ms ?? 25_000);
      const esperaMs = Number.isFinite(esperaBruta) ? Math.min(60_000, Math.max(50, Math.round(esperaBruta))) : 25_000;
      const timeoutEfetivo =
        typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
          ? Math.round(timeoutMs)
          : Math.max(5_000, esperaMs + MARGEM_TIMEOUT_POLL_MS);
      const corpo = {
        versao: String(pulso.versao || VERSAO_EXTENSAO).slice(0, 32),
        navegador: String(pulso.navegador || 'Chrome').slice(0, 64),
        abas_total: Math.max(0, Number.parseInt(String(pulso.abas_total ?? 0), 10) || 0),
        aba_ativa_titulo: String(pulso.aba_ativa_titulo || '').slice(0, 240),
        aba_ativa_url: sanitizarUrlParaTelemetria(pulso.aba_ativa_url || ''),
        muse_detectado: Boolean(pulso.muse_detectado),
        espera_ms: esperaMs,
      };
      if (typeof pulso.ajuda_limpa_em === 'number' && Number.isFinite(pulso.ajuda_limpa_em) && pulso.ajuda_limpa_em > 0) {
        corpo.ajuda_limpa_em = Math.trunc(pulso.ajuda_limpa_em);
      }
      const res = await requisitar({
        urlBase,
        rota: ROTAS_EXTENSAO.poll,
        metodo: 'POST',
        token,
        corpo,
        signal,
        timeoutMs: timeoutEfetivo,
      });
      if (!res.ok) return res;

      const payload = res.dados?.dados && typeof res.dados.dados === 'object' ? res.dados.dados : res.dados;
      const cfgSrv =
        payload?.config_servidor && typeof payload.config_servidor === 'object' && !Array.isArray(payload.config_servidor)
          ? payload.config_servidor
          : null;
      const ajudaBruta =
        payload?.ajuda && typeof payload.ajuda === 'object' && !Array.isArray(payload.ajuda)
          ? payload.ajuda
          : null;
      const ajudaSrv =
        ajudaBruta && typeof ajudaBruta.motivo === 'string' && ajudaBruta.motivo.trim()
          ? {
              motivo: ajudaBruta.motivo.trim().slice(0, 500),
              tab_id: Number.isInteger(ajudaBruta.tab_id) ? ajudaBruta.tab_id : null,
              em: typeof ajudaBruta.em === 'number' && Number.isFinite(ajudaBruta.em) ? ajudaBruta.em : null,
            }
          : null;
      return {
        ok: true,
        comandos: Array.isArray(payload?.comandos) ? payload.comandos : [],
        substituido: Boolean(payload?.substituido),
        versao_disponivel: payload?.versao_disponivel ?? payload?.versaoDisponivel ?? null,
        atualizar: Boolean(payload?.atualizar),
        ajuda: ajudaSrv,
        config_servidor: cfgSrv,
      };
    },

    async responderComando({ urlBase, token, comandoId, ok, dados = {}, erro = null, imagemBase64 = null }) {
      if (imagemBase64) {
        const bytesEst = estimarBytesImagemBase64(imagemBase64);
        if (bytesEst > MAX_PRINT_BYTES) {
          return {
            ok: false,
            revogado: false,
            erro: { status: 413, codigo: 'extensao.print_muito_grande', mensagem: 'Imagem excede o limite de 4 MiB.' },
          };
        }
      }
      const corpo = {
        ok: Boolean(ok),
        dados: dados ?? {},
        erro: erro ? String(erro).slice(0, 500) : null,
      };
      if (imagemBase64) {
        corpo.imagem_base64 = imagemBase64;
      }
      return requisitar({
        urlBase,
        rota: ROTAS_EXTENSAO.responder(comandoId),
        metodo: 'POST',
        token,
        corpo,
      });
    },

    async enviarCaixa({
      urlBase,
      token,
      pedido,
      titulo = '',
      url = '',
      selecao = null,
      textoPagina = null,
      imagemBase64 = null,
      imagens = null,
      funcionarioSlug = null,
      modo = null,
    }) {
      const pedidoLimpo = String(pedido || '').trim();
      if (!pedidoLimpo || pedidoLimpo.length > MAX_PEDIDO_CAIXA_CHARS) {
        return {
          ok: false,
          revogado: false,
          erro: {
            status: 400,
            codigo: 'extensao.pedido_invalido',
            mensagem: 'Escreva o pedido com 1 a 8000 caracteres.',
          },
        };
      }
      const listaImgs = Array.isArray(imagens)
        ? imagens
            .slice(0, 4)
            .map((im, i) =>
              typeof im === 'string'
                ? { base64: im, nome: `citacao-${i + 1}.png` }
                : { base64: String(im?.base64 || ''), nome: String(im?.nome || `citacao-${i + 1}.png`).slice(0, 120) },
            )
            .filter((im) => im.base64)
        : [];
      let totalImgBytes = 0;
      for (const im of listaImgs) totalImgBytes += estimarBytesImagemBase64(im.base64);
      if (imagemBase64 && listaImgs.length === 0) totalImgBytes = estimarBytesImagemBase64(imagemBase64);
      if (totalImgBytes > MAX_PRINT_BYTES) {
        return {
          ok: false,
          revogado: false,
          erro: { status: 413, codigo: 'extensao.print_muito_grande', mensagem: 'Print excede o limite de 4 MiB.' },
        };
      }
      const corpo = {
        pedido: pedidoLimpo,
        titulo: String(titulo || '').slice(0, 240),
        url: String(url || '').slice(0, 2048),
        selecao: selecao ? String(selecao).slice(0, MAX_CONTEXTO_ABA_CHARS) : null,
        texto_pagina: textoPagina ? String(textoPagina).slice(0, MAX_CONTEXTO_ABA_CHARS) : null,
        imagem_base64: listaImgs.length === 0 ? imagemBase64 || null : null,
        funcionario_slug: funcionarioSlug ? String(funcionarioSlug).trim() : null,
      };
      if (modo === 'enviar' || modo === 'rascunho') corpo.modo = modo;
      if (listaImgs.length > 0) corpo.imagens = listaImgs;
      const res = await requisitar({
        urlBase,
        rota: ROTAS_EXTENSAO.caixa,
        metodo: 'POST',
        token,
        corpo,
      });
      if (!res.ok) {
        if (res.erro?.status === 501 || res.erro?.codigo === 'servidor.nao_ligado') {
          return {
            ...res,
            erro: { ...res.erro, codigo: 'extensao.caixa_nao_ligada', mensagem: MSG_CAIXA_NAO_LIGADA },
          };
        }
        return res;
      }
      const payload = res.dados?.dados && typeof res.dados.dados === 'object' ? res.dados.dados : res.dados;
      if (payload?.destino === 'caixa') {
        const itemId = Number(payload?.item_id ?? payload?.itemId ?? 0);
        if (!Number.isInteger(itemId) || itemId <= 0) {
          return {
            ok: false,
            revogado: false,
            erro: { status: res.status, codigo: 'extensao.caixa_sem_destino', mensagem: MSG_CAIXA_SEM_DESTINO, pode_repetir: false },
          };
        }
        let caixaUrl = null;
        try {
          const u = new URL(String(payload?.caixa_url || ''));
          if ((u.protocol === 'https:' || u.protocol === 'http:') && u.pathname === '/caixa') caixaUrl = u.href;
        } catch {
          caixaUrl = null;
        }
        return {
          ok: true,
          destino: 'caixa',
          item_id: itemId,
          area: typeof payload?.area === 'string' ? payload.area : '',
          estado: typeof payload?.estado === 'string' ? payload.estado : 'pendente',
          conversa_id: Number.isInteger(payload?.conversa_id) ? payload.conversa_id : 0,
          anexos_salvos: Number.isInteger(payload?.anexos_salvos) ? payload.anexos_salvos : 0,
          print_incluido: Boolean(payload?.print_incluido ?? payload?.printIncluido),
          caixa_url: caixaUrl,
        };
      }
      const rascunhoBruto = payload?.rascunho_url ?? payload?.rascunhoUrl ?? null;
      if (rascunhoBruto != null) {
        const rascunhoUrl = validarUrlRascunho(rascunhoBruto);
        if (!rascunhoUrl) {
          return {
            ok: false,
            revogado: false,
            erro: { status: res.status, codigo: 'extensao.rascunho_invalido', mensagem: MSG_RASCUNHO_INVALIDO, pode_repetir: false },
          };
        }
        return { ok: true, destino: 'rascunho', rascunho_url: rascunhoUrl, conversa_id: 0 };
      }
      const conversaId = Number(payload?.conversa_id ?? payload?.conversaId ?? 0);
      if (!Number.isInteger(conversaId) || conversaId <= 0) {
        return {
          ok: false,
          revogado: false,
          erro: { status: res.status, codigo: 'extensao.caixa_sem_destino', mensagem: MSG_CAIXA_SEM_DESTINO, pode_repetir: false },
        };
      }
      return {
        ok: true,
        destino: 'conversa',
        conversa_id: conversaId,
        print_caminho: payload?.print_caminho ?? payload?.printCaminho ?? null,
      };
    },

    async listarEquipe({ urlBase, token }) {
      const res = await requisitar({
        urlBase,
        rota: ROTAS_EXTENSAO.equipe,
        metodo: 'GET',
        token,
      });
      if (!res.ok) return res;
      const bruto = res.dados;
      const lista = Array.isArray(bruto)
        ? bruto
        : Array.isArray(bruto?.funcionarios)
          ? bruto.funcionarios
          : Array.isArray(bruto?.equipe)
            ? bruto.equipe
            : Array.isArray(bruto?.dados)
              ? bruto.dados
              : [];
      return {
        ok: true,
        funcionarios: lista
          .filter((f) => f && typeof f === 'object' && typeof f.slug === 'string')
          .slice(0, 200)
          .map((f) => ({
            id: f.id ?? 0,
            slug: String(f.slug),
            nome: String(f.nome || f.slug),
            papel: String(f.papel || ''),
          })),
      };
    },
  };
}
