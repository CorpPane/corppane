#!/usr/bin/env node
// Sincronizador dinâmico fail-open dos modelos da Lyber AI para o adaptador DeepSeek Harness
// (`dados/adaptadores/dsh`) do CorpPane.
//
// Como funciona em produção (/opt/corppane/adaptadores/dsh-* é somente-leitura, dono root):
// - No modo lançador (`--resolver --base <lyber.patch.yml> --dsh-home <pasta-do-perfil>`), chamado
//   pelo script `dsh` apenas quando `LYBER_API_KEY` está presente no ambiente do perfil:
//   1. Usa `$DSH_HOME/cache/lyber.patch.yml` (0600, dentro do `$DSH_HOME` 0700 do perfil) se o
//      hash SHA-256 da base bater e o cache estiver dentro do TTL (15 min) -> 0 chamadas de rede.
//   2. Se o cache estiver ausente, vencido ou a base mudou (atualização do CorpPane), consulta
//      `GET https://api.lyber.ai/v1/models` com `Authorization: Bearer $LYBER_API_KEY` (timeout
//      curto de 3 s, `redirect: 'manual'` recusando 3xx, sem ler URL de env), mescla os modelos
//      `ready !== false` sobre a base somente-leitura e grava atomicamente em
//      `$DSH_HOME/cache/lyber.patch.yml` (temporário aleatório com `O_CREAT|O_EXCL|O_NOFOLLOW`,
//      `fchmod`/`fsync` no fd e recusa de symlinks em todo o caminho).
//   3. Em qualquer erro de rede/HTTP/JSON/FS (fail-open), volta imediatamente para o cache válido
//      da mesma base ou para a base somente-leitura `$AQUI/lyber.patch.yml`.
// - Nunca toca em `.credentials.yaml`, nunca grava nem loga `LYBER_API_KEY` e nunca polui `stdout`
//   no modo `--resolver` (imprime só o caminho do patch resolvido; avisos vão para `stderr`).
//
// Uso manual (dry-run por padrão, só grava com `--aplicar`; rode SEMPRE como o usuário dono
// do serviço/perfil, ex. `sudo -u corppane-no-prod ...`, nunca como `root`):
//   node dados/adaptadores/dsh/sync-lyber.mjs --base dados/adaptadores/dsh/lyber.patch.yml --origem catalog
//   sudo -u corppane-no-prod node /opt/corppane/adaptadores/dsh-0.3.0-rc.4/sync-lyber.mjs \
//     --base /opt/corppane/adaptadores/dsh-0.3.0-rc.4/lyber.patch.yml \
//     --destino "$DSH_HOME/cache/lyber.patch.yml" --aplicar
import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { basename, dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

export const DEFAULT_LYBER_BASE_URL = 'https://api.lyber.ai/v1';
export const DEFAULT_TTL_S = 15 * 60;
export const DEFAULT_TIMEOUT_MS = 3000;
export const DEFAULT_MAX_TOKENS = 40000;
export const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

const MODEL_ID_OK = /^[A-Za-z0-9._:/-]{1,128}$/;
const PI_AI_THINKING_LEVELS = new Set(['off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max']);
const HEADER_PREFIX = '# corppane-dsh-lyber-sync ';
const HEADER_RE = /^# corppane-dsh-lyber-sync base_sha256=([0-9a-f]{64}) synced_at=(\d+)\r?\n/;

// Visão comprovada em benchmark real no Kimi K3.1 Pro, embora `/v1/catalog` omita `image_input`.
export const MODELOS_VISAO_COMPROVADA = Object.freeze(['kimi-k31-pro-abliterated']);

export function localizarPacoteDsh(basePatch) {
  const dirBase = basePatch ? dirname(basePatch) : dirname(realpathSync(new URL(import.meta.url)));
  return join(dirBase, 'app', 'node_modules', '@deepseek-ai', 'dsh', 'package.json');
}

export function carregarYaml(dshPkg) {
  if (!dshPkg) {
    throw new Error('Caminho do package.json do @deepseek-ai/dsh ausente.');
  }
  return createRequire(dshPkg)('yaml');
}

export function ehProvedorLyber(provId, cfg) {
  const id = String(provId || '').toLowerCase();
  const base = String(cfg?.baseURL || '').toLowerCase();
  return id === 'lyber' || id === 'lyberai' || base.includes('api.lyber.ai');
}

export function sanitizarErroSemChave(mensagem, apiKey) {
  let s = String(mensagem || 'erro desconhecido');
  if (apiKey && typeof apiKey === 'string' && apiKey.length >= 4) {
    s = s.split(apiKey).join('<REDACTED>');
  }
  return s.replace(/lyber_[A-Za-z0-9_-]{8,}/g, 'lyber_<REDACTED>');
}

function urlPermitida(rawUrl, permitirHttpLocal = false) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return false;
  }
  if (u.protocol === 'https:') return true;
  if (
    permitirHttpLocal
    && u.protocol === 'http:'
    && (u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]')
  ) {
    return true;
  }
  return false;
}

export async function buscarModelosLyber({
  baseUrl = DEFAULT_LYBER_BASE_URL,
  apiKey = null,
  origem = 'auto',
  timeoutMs = DEFAULT_TIMEOUT_MS,
  permitirHttpLocal = false,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch indisponível neste runtime Node.');
  }
  const baseLimpa = String(baseUrl || DEFAULT_LYBER_BASE_URL).replace(/\/+$/, '');
  if (!urlPermitida(baseLimpa, permitirHttpLocal)) {
    throw new Error(`URL inválida ou não HTTPS recusada: ${baseLimpa}`);
  }
  const modo = String(origem || 'auto').toLowerCase();
  if (!['auto', 'models', 'catalog'].includes(modo)) {
    throw new Error(`Origem inválida: ${origem} (use auto, models ou catalog).`);
  }

  let endpoint;
  let origemUsada;
  const headers = { Accept: 'application/json', 'User-Agent': 'CorpPane-DSH-LyberSync/1.0' };
  if (modo === 'models') {
    if (!apiKey) throw new Error('Origem "models" exige LYBER_API_KEY.');
    endpoint = `${baseLimpa}/models`;
    origemUsada = 'models';
    headers.Authorization = `Bearer ${apiKey}`;
  } else if (modo === 'catalog') {
    endpoint = `${baseLimpa}/catalog`;
    origemUsada = 'catalog';
  } else if (apiKey) {
    endpoint = `${baseLimpa}/models`;
    origemUsada = 'models';
    headers.Authorization = `Bearer ${apiKey}`;
  } else {
    endpoint = `${baseLimpa}/catalog`;
    origemUsada = 'catalog';
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error(`timeout após ${timeoutMs} ms`)), timeoutMs);
  try {
    // `redirect: 'manual'` evita vazar `Authorization: Bearer` em redirecionamentos.
    const resp = await fetchImpl(endpoint, {
      method: 'GET',
      headers,
      redirect: 'manual',
      signal: ctrl.signal,
    });
    if (resp.status >= 300 && resp.status < 400) {
      throw new Error(`HTTP ${resp.status} (redirect recusado) em ${endpoint}`);
    }
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} em ${endpoint}`);
    }
    let payload;
    if (resp.body && typeof resp.body.getReader === 'function') {
      const reader = resp.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          const buf = value instanceof Uint8Array ? value : Buffer.from(value);
          total += buf.byteLength;
          if (total > MAX_RESPONSE_BYTES) {
            await reader.cancel().catch(() => {});
            throw new Error(`Resposta excede o teto de ${MAX_RESPONSE_BYTES} bytes.`);
          }
          chunks.push(buf);
        }
      } finally {
        try { reader.releaseLock(); } catch {}
      }
      const texto = Buffer.concat(chunks, total).toString('utf8');
      payload = JSON.parse(texto);
    } else if (typeof resp.text === 'function') {
      const texto = await resp.text();
      if (Buffer.byteLength(texto, 'utf8') > MAX_RESPONSE_BYTES) {
        throw new Error(`Resposta excede o teto de ${MAX_RESPONSE_BYTES} bytes.`);
      }
      payload = JSON.parse(texto);
    } else if (typeof resp.json === 'function') {
      payload = await resp.json();
    } else {
      throw new Error('Resposta HTTP sem método body.getReader()/text()/json().');
    }
    if (!payload || !Array.isArray(payload.data)) {
      throw new Error(`Resposta inesperada de ${endpoint}: esperado campo array "data".`);
    }
    return { origemUsada, endpoint, modelosBrutos: payload.data };
  } catch (err) {
    throw new Error(sanitizarErroSemChave(err?.message || err, apiKey));
  } finally {
    clearTimeout(timer);
  }
}

export function mapearReasoningEfforts(options) {
  if (!Array.isArray(options) || options.length === 0) return null;
  const out = {};
  for (const raw of options) {
    const tok = String(raw || '').trim().toLowerCase();
    if (!tok) continue;
    if (tok === 'none' || tok === 'off') {
      out.off = null;
    } else if (PI_AI_THINKING_LEVELS.has(tok)) {
      out[tok] = tok;
    }
  }
  // dsh-llm-pi-ai exige ao menos um nível além de `off` quando `reasoningEfforts` é objeto.
  const temNivelAtivo = Object.keys(out).some((k) => k !== 'off');
  return temNivelAtivo ? out : null;
}

function resolverMaxTokensSeguro(entry, existente, contextWindow) {
  const existVal = Number.isInteger(existente?.maxTokens) && existente.maxTokens > 0
    ? existente.maxTokens
    : null;
  const ly = entry?.lyber && typeof entry.lyber === 'object' ? entry.lyber : {};
  const maxOutApi = [ly.default_max_output_tokens, ly.max_output_tokens, entry?.max_output_tokens]
    .find((n) => Number.isInteger(n) && n > 0) ?? null;

  let escolhido = existVal ?? DEFAULT_MAX_TOKENS;
  if (maxOutApi !== null && escolhido > maxOutApi) {
    escolhido = maxOutApi;
  }
  if (Number.isInteger(contextWindow) && contextWindow > 1 && escolhido >= contextWindow) {
    escolhido = Math.max(1, Math.min(DEFAULT_MAX_TOKENS, Math.floor(contextWindow / 2)));
  }
  return escolhido;
}

export function ehModeloZdrHosted(entry) {
  const id = typeof entry?.id === 'string' ? entry.id.trim().toLowerCase() : '';
  const offering = String(entry?.lyber?.offering || '').trim().toLowerCase();
  return offering === 'hosted' && id !== 'qwen4-35b-a3b-abliterated';
}

export function modeloSemSuporteATools(entry) {
  const ly = entry?.lyber && typeof entry.lyber === 'object' ? entry.lyber : {};
  const lyCaps = ly.capabilities && typeof ly.capabilities === 'object' ? ly.capabilities : {};
  const caps = entry?.capabilities && typeof entry.capabilities === 'object' ? entry.capabilities : {};
  return (
    lyCaps.tools === false
    || lyCaps.tool_use === false
    || lyCaps.tool_call === false
    || ly.tools === false
    || ly.tool_use === false
    || ly.tool_call === false
    || caps.tools === false
    || caps.tool_use === false
    || caps.tool_call === false
    || entry?.tools === false
    || entry?.tool_use === false
    || entry?.tool_call === false
  );
}

function sinalSuporteThinkingBudget(entry) {
  const ly = entry?.lyber && typeof entry.lyber === 'object' ? entry.lyber : {};
  if (Number.isInteger(ly.thinking_token_budget_max)) {
    return ly.thinking_token_budget_max > 0;
  }
  if (
    ly.thinking_token_budget_max === false
    || ly.supports_thinking_token_budget === false
    || ly.capabilities?.thinking_token_budget === false
    || entry?.capabilities?.thinking_token_budget === false
  ) {
    return false;
  }
  const paramsList = [
    ...(Array.isArray(entry?.supported_parameters) ? entry.supported_parameters : []),
    ...(Array.isArray(ly.supported_parameters) ? ly.supported_parameters : []),
  ];
  if (paramsList.some((p) => String(p || '').trim() === 'thinking_token_budget')) {
    return true;
  }
  return null;
}

export function converterModeloLyberParaDsh(entry, existente = null, { api = 'openai-completions' } = {}) {
  if (!entry || typeof entry !== 'object') return null;
  const id = typeof entry.id === 'string' ? entry.id.trim() : '';
  if (!id || !MODEL_ID_OK.test(id)) return null;

  const ly = entry.lyber && typeof entry.lyber === 'object' ? entry.lyber : {};
  const nomeApi = (typeof ly?.presentation?.display_name === 'string' && ly.presentation.display_name.trim())
    || (typeof entry.name === 'string' && entry.name.trim())
    || '';
  let name = (typeof existente?.name === 'string' && existente.name.trim()) || nomeApi || id;
  if (!ehModeloZdrHosted(entry) && !/\(sem zdr\)/i.test(name)) {
    name = `${name} (sem ZDR)`;
  }

  const ctxApi = Number.isInteger(entry.context_length) && entry.context_length > 0 ? entry.context_length : null;
  const ctxExist = Number.isInteger(existente?.contextWindow) && existente.contextWindow > 0 ? existente.contextWindow : null;
  const contextWindow = ctxApi ?? ctxExist ?? 1048576;

  let input;
  if (ly.image_input === true) {
    input = ['text', 'image'];
  } else if (ly.image_input === false) {
    input = ['text'];
  } else {
    const existTemImg = Array.isArray(existente?.input) && existente.input.includes('image');
    input = (existTemImg || MODELOS_VISAO_COMPROVADA.includes(id)) ? ['text', 'image'] : ['text'];
  }

  // Não fabricar `{ high: 'high' }` quando a API anuncia modelo sem raciocínio (só `none`/vazio
  // ou `reasoning === false`); omitir `reasoningEfforts` faz `dsh-llm-pi-ai` resolver `reasoning: false`.
  const semRaciocinioExplicito = ly.reasoning === false || ly.supports_reasoning === false;
  const temOpcoesEsforco = Array.isArray(ly.reasoning_effort_options);
  const effortsApi = temOpcoesEsforco ? mapearReasoningEfforts(ly.reasoning_effort_options) : null;
  const effortsExist = existente?.reasoningEfforts && typeof existente.reasoningEfforts === 'object' && !Array.isArray(existente.reasoningEfforts)
    ? { ...existente.reasoningEfforts }
    : null;
  let reasoningEfforts;
  if (semRaciocinioExplicito) {
    reasoningEfforts = undefined;
  } else if (temOpcoesEsforco) {
    reasoningEfforts = effortsApi ?? undefined;
  } else {
    reasoningEfforts = effortsExist ?? undefined;
  }

  const base = existente && typeof existente === 'object' ? { ...existente } : {};
  delete base.compat;
  delete base.reasoningEfforts;

  // Em `openai-completions`, a medição do OpenCode/CorpPane mostrou que `max_tokens` explícito
  // (40000) evita resposta vazia sob raciocínio longo; em `openai-responses` omitimos `maxTokens`.
  const ehCompletions = String(api || 'openai-completions') === 'openai-completions';
  const maxTokens = ehCompletions ? resolverMaxTokensSeguro(entry, existente, contextWindow) : undefined;
  if (!ehCompletions) {
    delete base.maxTokens;
  }

  // `thinkingTokenBudgetField`: adiciona quando a API anuncia suporte (`thinking_token_budget_max > 0`
  // ou `supported_parameters` contém `thinking_token_budget`), remove só quando negado explicitamente
  // (`0` ou `false`), e preserva da base quando o campo vier ausente.
  const sinalBudget = ehCompletions ? sinalSuporteThinkingBudget(entry) : false;
  const compatExist = existente?.compat && typeof existente.compat === 'object' && !Array.isArray(existente.compat)
    ? { ...existente.compat }
    : {};
  if (ehCompletions) {
    if (sinalBudget === true) {
      compatExist.thinkingTokenBudgetField = 'thinking_token_budget';
    } else if (sinalBudget === false) {
      delete compatExist.thinkingTokenBudgetField;
    } else if (existente === null) {
      delete compatExist.thinkingTokenBudgetField;
    }
  }

  const out = {
    ...base,
    id,
    name,
    contextWindow,
  };
  if (maxTokens !== undefined) {
    out.maxTokens = maxTokens;
  }
  if (Object.keys(compatExist).length > 0) {
    out.compat = compatExist;
  }
  if (reasoningEfforts !== undefined) {
    out.reasoningEfforts = reasoningEfforts;
  }
  out.input = input;
  return out;
}

function mesmaListaStr(a, b) {
  return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => v === b[i]);
}

function mesmoMapaFlat(a, b) {
  const oa = a && typeof a === 'object' && !Array.isArray(a) ? a : null;
  const ob = b && typeof b === 'object' && !Array.isArray(b) ? b : null;
  if (!oa && !ob) return true;
  if (!oa || !ob) return false;
  const ka = Object.keys(oa);
  const kb = Object.keys(ob);
  if (ka.length !== kb.length) return false;
  return ka.every((k) => Object.prototype.hasOwnProperty.call(ob, k) && oa[k] === ob[k]);
}

function mesmoModeloDsh(a, b) {
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
  if (a.id !== b.id || a.name !== b.name || a.contextWindow !== b.contextWindow) return false;
  if (a.maxTokens !== b.maxTokens) return false;
  if (!mesmaListaStr(a.input, b.input)) return false;
  if (!mesmoMapaFlat(a.reasoningEfforts, b.reasoningEfforts)) return false;
  if (!mesmoMapaFlat(a.compat, b.compat)) return false;
  return true;
}

function provedorCompativel(provRef, provAlvo) {
  if (!provRef) return true;
  const r = String(provRef).trim().toLowerCase();
  const a = String(provAlvo || '').trim().toLowerCase();
  return r === a || r === 'lyber' || r === 'lyberai';
}

export function coletarModelosReferenciadosNoPatch(doc, provId) {
  const refs = new Map();
  const registrar = (modeloId, origem) => {
    const limpo = typeof modeloId === 'string' ? modeloId.trim() : '';
    if (!limpo) return;
    if (!refs.has(limpo)) refs.set(limpo, new Set());
    refs.get(limpo).add(origem);
  };
  const extrairValorModelo = (valor, providerCfg, origem) => {
    if (typeof valor === 'string') {
      const s = valor.trim();
      if (!s) return;
      const sepColon = s.indexOf(':');
      const sepSlash = s.indexOf('/');
      if (sepColon > 0) {
        if (provedorCompativel(s.slice(0, sepColon), provId)) registrar(s.slice(sepColon + 1), origem);
        return;
      }
      if (sepSlash > 0) {
        if (provedorCompativel(s.slice(0, sepSlash), provId)) registrar(s.slice(sepSlash + 1), origem);
        return;
      }
      if (provedorCompativel(providerCfg, provId)) registrar(s, origem);
      return;
    }
    if (Array.isArray(valor) && valor.length >= 2 && typeof valor[0] === 'string' && typeof valor[1] === 'string') {
      if (provedorCompativel(valor[0], provId)) registrar(valor[1], origem);
      return;
    }
    if (valor && typeof valor === 'object') {
      const p = typeof valor.provider === 'string' ? valor.provider : providerCfg;
      if (typeof valor.model === 'string') extrairValorModelo(valor.model, p, origem);
      if (typeof valor.id === 'string') extrairValorModelo(valor.id, p, origem);
    }
  };

  for (const item of Array.isArray(doc) ? doc : []) {
    if (!item || typeof item !== 'object' || item.id === 'llm-pi-ai') continue;
    const cfg = item.config;
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) continue;
    const itemId = typeof item.id === 'string' && item.id.trim() ? item.id.trim() : 'plugin';
    const providerCfg = typeof cfg.provider === 'string' ? cfg.provider : null;
    if ('model' in cfg) extrairValorModelo(cfg.model, providerCfg, `${itemId}.config.model`);
    if ('defaultModel' in cfg) extrairValorModelo(cfg.defaultModel, providerCfg, `${itemId}.config.defaultModel`);
  }
  return refs;
}

export function sincronizarModelosNoPatchYaml(
  textoYaml,
  modelosBrutos,
  {
    yamlMod,
    incluirIndisponiveis = false,
    incluirSemZdr = false,
    podarAposentados = false,
  } = {},
) {
  if (!yamlMod) throw new Error('Módulo yaml obrigatório.');
  const doc = yamlMod.parse(textoYaml);
  if (!Array.isArray(doc)) {
    throw new Error('lyber.patch.yml inválido: esperado array YAML de plugins.');
  }
  const llm = doc.find((item) => item && typeof item === 'object' && item.id === 'llm-pi-ai');
  const providers = llm?.config?.providers;
  if (!providers || typeof providers !== 'object' || Array.isArray(providers)) {
    return {
      mudou: false,
      provedores: [],
      adicionados: [],
      atualizados: [],
      mantidos: [],
      ignoradosIndisponiveis: [],
      ignoradosSemZdr: [],
      ignoradosSemTools: [],
      aposentados: [],
      removidos: [],
      preservadosEmUso: [],
      avisos: [],
      motivo: 'bloco llm-pi-ai/providers ausente',
      yaml: textoYaml,
    };
  }

  const elegiveis = [];
  const ignoradosIndisponiveis = [];
  const ignoradosSemZdr = new Set();
  const ignoradosSemTools = new Set();
  const vistosRemoto = new Set();
  for (const entry of Array.isArray(modelosBrutos) ? modelosBrutos : []) {
    const id = typeof entry?.id === 'string' ? entry.id.trim() : '';
    if (!id || !MODEL_ID_OK.test(id) || vistosRemoto.has(id)) continue;
    vistosRemoto.add(id);
    if (entry?.lyber?.ready === false && !incluirIndisponiveis) {
      ignoradosIndisponiveis.push(id);
      continue;
    }
    elegiveis.push(entry);
  }
  const idsAtivos = new Set(elegiveis.map((e) => e.id.trim()));

  const provedores = [];
  const adicionados = new Set();
  const atualizados = new Set();
  const mantidos = new Set();
  const aposentados = new Set();
  const removidos = new Set();
  const preservadosEmUso = new Set();
  const avisos = [];
  let mudou = false;

  for (const [provId, cfg] of Object.entries(providers)) {
    if (!cfg || typeof cfg !== 'object' || !ehProvedorLyber(provId, cfg)) continue;
    provedores.push(provId);
    const api = cfg.api || 'openai-completions';
    const modelosEmUso = coletarModelosReferenciadosNoPatch(doc, provId);

    // Garante que `thinkingTokenBudgetField` não fique no nível do provedor quando os modelos
    // gerenciam isso individualmente (evita enviar o campo para modelos sem suporte).
    if (cfg.compat && typeof cfg.compat === 'object' && 'thinkingTokenBudgetField' in cfg.compat) {
      delete cfg.compat.thinkingTokenBudgetField;
      mudou = true;
    }

    if (!Array.isArray(cfg.models)) {
      cfg.models = [];
      mudou = true;
    }

    const existentesPorId = new Map();
    for (const m of cfg.models) {
      if (m && typeof m === 'object' && typeof m.id === 'string' && m.id.trim()) {
        existentesPorId.set(m.id.trim(), m);
      }
    }

    const proximos = [];
    const jaProcessados = new Set();
    for (const m of cfg.models) {
      const id = m && typeof m === 'object' && typeof m.id === 'string' ? m.id.trim() : '';
      if (!id) {
        proximos.push(m);
        continue;
      }
      if (jaProcessados.has(id)) {
        mudou = true;
        continue;
      }
      jaProcessados.add(id);

      if (idsAtivos.has(id)) {
        const bruto = elegiveis.find((e) => e.id.trim() === id);
        const convertido = converterModeloLyberParaDsh(bruto, m, { api });
        if (convertido && !mesmoModeloDsh(m, convertido)) {
          proximos.push(convertido);
          atualizados.add(id);
          mudou = true;
        } else {
          proximos.push(m);
          mantidos.add(id);
        }
      } else {
        aposentados.add(id);
        if (podarAposentados) {
          const origensUso = modelosEmUso.get(id);
          if (origensUso && origensUso.size > 0) {
            preservadosEmUso.add(id);
            avisos.push(
              `Modelo aposentado "${id}" preservado mesmo com --podar-aposentados porque segue referenciado em ${[...origensUso].join(', ')}.`,
            );
            proximos.push(m);
          } else {
            removidos.add(id);
            mudou = true;
          }
        } else {
          proximos.push(m);
        }
      }
    }

    for (const entry of elegiveis) {
      const id = entry.id.trim();
      if (existentesPorId.has(id)) continue;
      // Alinhado com benchmarks.rs (#1980): modelos novos sem `offering == "hosted"` (sem ZDR)
      // não entram automaticamente; modelos novos sem suporte a tools ficam fora do `dsh`.
      if (!incluirSemZdr && !ehModeloZdrHosted(entry)) {
        ignoradosSemZdr.add(id);
        continue;
      }
      if (modeloSemSuporteATools(entry)) {
        ignoradosSemTools.add(id);
        continue;
      }
      const convertido = converterModeloLyberParaDsh(entry, null, { api });
      if (!convertido) continue;
      proximos.push(convertido);
      adicionados.add(id);
      mudou = true;
    }

    cfg.models = proximos;
  }

  if (!provedores.length) {
    return {
      mudou: false,
      provedores: [],
      adicionados: [],
      atualizados: [],
      mantidos: [],
      ignoradosIndisponiveis,
      ignoradosSemZdr: [...ignoradosSemZdr],
      ignoradosSemTools: [...ignoradosSemTools],
      aposentados: [],
      removidos: [],
      preservadosEmUso: [],
      avisos: [],
      motivo: 'nenhum provedor Lyber encontrado',
      yaml: textoYaml,
    };
  }

  return {
    mudou,
    provedores,
    adicionados: [...adicionados],
    atualizados: [...atualizados],
    mantidos: [...mantidos],
    ignoradosIndisponiveis,
    ignoradosSemZdr: [...ignoradosSemZdr],
    ignoradosSemTools: [...ignoradosSemTools],
    aposentados: [...aposentados],
    removidos: [...removidos],
    preservadosEmUso: [...preservadosEmUso],
    avisos,
    motivo: mudou ? 'atualizado' : 'ja_sincronizado',
    yaml: yamlMod.stringify(doc),
  };
}

function sha256Hex(texto) {
  return createHash('sha256').update(texto, 'utf8').digest('hex');
}

function lerCabecalhoCache(texto) {
  const m = HEADER_RE.exec(texto);
  if (!m) return null;
  const syncedAt = Number(m[2]);
  if (!Number.isFinite(syncedAt) || syncedAt <= 0) return null;
  return { baseSha256: m[1], syncedAt };
}

function validarDiretorioNaoSymlink(dirPath, rotulo) {
  let st;
  try {
    st = lstatSync(dirPath);
  } catch (err) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Recusado: ${rotulo} é symlink (${dirPath}).`);
  }
  if (!st.isDirectory()) {
    throw new Error(`Recusado: ${rotulo} não é diretório (${dirPath}).`);
  }
  return st;
}

export function escreverAtomicoSeguro(caminho, conteudo, modo = 0o600) {
  if (basename(caminho) === '.credentials.yaml') {
    throw new Error('Recusado: este script nunca altera .credentials.yaml.');
  }
  const dir = dirname(caminho);
  validarDiretorioNaoSymlink(dir, 'diretório de destino');

  let stAntes = null;
  try {
    stAntes = lstatSync(caminho);
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  if (stAntes) {
    if (stAntes.isSymbolicLink()) {
      throw new Error(`Recusado: destino é symlink (${caminho}).`);
    }
    if (!stAntes.isFile()) {
      throw new Error(`Recusado: destino não é arquivo regular (${caminho}).`);
    }
  }

  const sufixo = randomBytes(12).toString('hex');
  const tmp = join(dir, `.${basename(caminho)}.lyber-sync.${sufixo}.tmp`);
  const flags = fsConstants.O_WRONLY
    | fsConstants.O_CREAT
    | fsConstants.O_EXCL
    | (fsConstants.O_NOFOLLOW ?? 0);
  let fd = null;
  let tmpCriado = false;
  try {
    fd = openSync(tmp, flags, modo);
    tmpCriado = true;
    writeFileSync(fd, conteudo, 'utf8');
    fchmodSync(fd, modo);
    fsyncSync(fd);
    closeSync(fd);
    fd = null;

    // Revalida o destino imediatamente antes da troca atômica para evitar symlink/TOCTOU.
    try {
      const stCheck = lstatSync(caminho);
      if (stCheck.isSymbolicLink()) {
        throw new Error(`Recusado: destino virou symlink antes da troca atômica (${caminho}).`);
      }
      if (!stCheck.isFile()) {
        throw new Error(`Recusado: destino deixou de ser arquivo regular (${caminho}).`);
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }

    renameSync(tmp, caminho);
    tmpCriado = false;
  } catch (err) {
    if (fd !== null) {
      try { closeSync(fd); } catch {}
    }
    if (tmpCriado) {
      try { unlinkSync(tmp); } catch {}
    }
    throw err;
  }
}

export async function resolverPatchParaLancador({
  basePatch,
  dshHome = process.env.DSH_HOME || '',
  apiKey = process.env.LYBER_API_KEY || '',
  dshPkg = null,
  ttlS = DEFAULT_TTL_S,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  nowMs = Date.now(),
  baseUrl = DEFAULT_LYBER_BASE_URL,
  permitirHttpLocal = false,
  fetchImpl = globalThis.fetch,
  yamlMod = null,
} = {}) {
  const fallback = (motivo, extra = {}) => ({
    patchPath: basePatch,
    origem: 'base',
    atualizado: false,
    motivo,
    ...extra,
  });

  if (!basePatch) return fallback('base_ausente');
  const chaveLimpa = typeof apiKey === 'string' && !/[\r\n\0]/.test(apiKey) ? apiKey.trim() : '';
  if (!chaveLimpa) return fallback('sem_chave_lyber');
  if (!dshHome || typeof dshHome !== 'string') return fallback('sem_dsh_home');

  let baseTexto;
  try {
    const stBase = lstatSync(basePatch);
    if (stBase.isSymbolicLink() || !stBase.isFile()) {
      return fallback('base_invalida');
    }
    baseTexto = readFileSync(basePatch, 'utf8');
  } catch (err) {
    return fallback('erro_ler_base', { erro: sanitizarErroSemChave(err?.message || err, chaveLimpa) });
  }

  let yaml;
  try {
    yaml = yamlMod ?? carregarYaml(dshPkg || localizarPacoteDsh(basePatch));
  } catch (err) {
    return fallback('yaml_indisponivel', { erro: sanitizarErroSemChave(err?.message || err, chaveLimpa) });
  }

  const baseSha256 = sha256Hex(baseTexto);
  const cacheDir = join(dshHome, 'cache');
  const cacheFile = join(cacheDir, 'lyber.patch.yml');

  // Valida que DSH_HOME, cacheDir e cacheFile não são symlinks.
  try {
    const stHome = validarDiretorioNaoSymlink(dshHome, 'DSH_HOME');
    if (!stHome) return fallback('dsh_home_ausente');
    validarDiretorioNaoSymlink(cacheDir, 'diretório de cache');
  } catch (err) {
    return fallback('cache_inseguro', { erro: sanitizarErroSemChave(err?.message || err, chaveLimpa) });
  }

  let cacheTextoExistente = null;
  let cacheValidoMesmaBase = false;
  let stCache = null;
  try {
    stCache = lstatSync(cacheFile);
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      return fallback('erro_ler_cache', { erro: sanitizarErroSemChave(err?.message || err, chaveLimpa) });
    }
  }
  if (stCache) {
    // Recusa dura apenas para symlink ou arquivo não-regular; se for arquivo regular com conteúdo
    // corrompido ou ilegível, seguimos para a busca na rede para sobrescrevê-lo atomicamente.
    if (stCache.isSymbolicLink() || !stCache.isFile()) {
      return fallback('cache_inseguro', { erro: `Recusado: cache não é arquivo regular (${cacheFile}).` });
    }
    try {
      cacheTextoExistente = readFileSync(cacheFile, 'utf8');
      const meta = lerCabecalhoCache(cacheTextoExistente);
      if (meta && meta.baseSha256 === baseSha256) {
        const parsed = yaml.parse(cacheTextoExistente);
        if (Array.isArray(parsed)) {
          cacheValidoMesmaBase = true;
          const idadeMs = nowMs - meta.syncedAt;
          if (idadeMs >= 0 && idadeMs < ttlS * 1000) {
            return {
              patchPath: cacheFile,
              origem: 'cache_fresco',
              atualizado: false,
              motivo: 'ttl_valido',
            };
          }
        }
      }
    } catch {
      // Cache corrompido ou ilegível: ignora e regenera a partir da rede.
      cacheTextoExistente = null;
      cacheValidoMesmaBase = false;
    }
  }

  try {
    const { origemUsada, modelosBrutos } = await buscarModelosLyber({
      baseUrl,
      apiKey: chaveLimpa,
      origem: 'models',
      timeoutMs,
      permitirHttpLocal,
      fetchImpl,
    });
    const res = sincronizarModelosNoPatchYaml(baseTexto, modelosBrutos, {
      yamlMod: yaml,
      incluirIndisponiveis: false,
      podarAposentados: false,
    });
    if (!res.provedores.length) {
      return fallback('sem_provedor_lyber');
    }

    mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
    validarDiretorioNaoSymlink(cacheDir, 'diretório de cache');

    const cabecalho = `${HEADER_PREFIX}base_sha256=${baseSha256} synced_at=${Math.floor(nowMs)}\n`;
    escreverAtomicoSeguro(cacheFile, cabecalho + res.yaml, 0o600);
    return {
      patchPath: cacheFile,
      origem: 'sincronizado',
      origemApi: origemUsada,
      atualizado: true,
      motivo: res.motivo,
      adicionados: res.adicionados,
      atualizados: res.atualizados,
      ignoradosIndisponiveis: res.ignoradosIndisponiveis,
      ignoradosSemZdr: res.ignoradosSemZdr,
      ignoradosSemTools: res.ignoradosSemTools,
    };
  } catch (err) {
    const erro = sanitizarErroSemChave(err?.message || err, chaveLimpa);
    if (cacheValidoMesmaBase && cacheTextoExistente !== null) {
      return {
        patchPath: cacheFile,
        origem: 'cache_expirado_fallback',
        atualizado: false,
        motivo: 'falha_rede_usando_cache',
        erro,
      };
    }
    return fallback('falha_rede_usando_base', { erro });
  }
}

function parseArgs(argv) {
  let resolver = false;
  let aplicar = false;
  let basePatch = join(dirname(realpathSync(new URL(import.meta.url))), 'lyber.patch.yml');
  let destino = null;
  let dshHome = process.env.DSH_HOME || '';
  let dshPkg = null;
  let origem = 'auto';
  let baseUrl = DEFAULT_LYBER_BASE_URL;
  let modelosJson = null;
  let incluirIndisponiveis = false;
  let incluirSemZdr = false;
  let podarAposentados = false;
  let timeoutMs = DEFAULT_TIMEOUT_MS;
  let ttlS = DEFAULT_TTL_S;
  let permitirHttpLocal = false;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--resolver') resolver = true;
    else if (a === '--aplicar') aplicar = true;
    else if (a === '--dry-run') aplicar = false;
    else if (a === '--incluir-indisponiveis') incluirIndisponiveis = true;
    else if (a === '--incluir-sem-zdr') incluirSemZdr = true;
    else if (a === '--podar-aposentados') podarAposentados = true;
    else if (a === '--permitir-http-local') permitirHttpLocal = true;
    else if (a === '--base' && argv[i + 1]) basePatch = argv[++i];
    else if (a === '--destino' && argv[i + 1]) destino = argv[++i];
    else if (a === '--dsh-home' && argv[i + 1]) dshHome = argv[++i];
    else if (a === '--dsh-pkg' && argv[i + 1]) dshPkg = argv[++i];
    else if (a === '--origem' && argv[i + 1]) origem = argv[++i];
    else if (a === '--base-url' && argv[i + 1]) baseUrl = argv[++i];
    else if (a === '--modelos-json' && argv[i + 1]) modelosJson = argv[++i];
    else if (a === '--timeout-ms' && argv[i + 1]) timeoutMs = Number(argv[++i]) || DEFAULT_TIMEOUT_MS;
    else if (a === '--ttl-s' && argv[i + 1]) ttlS = Math.max(0, Number(argv[++i]) || DEFAULT_TTL_S);
    else throw new Error(`Flag desconhecida: ${a}`);
  }

  return {
    resolver,
    aplicar,
    basePatch,
    destino,
    dshHome,
    dshPkg,
    origem,
    baseUrl,
    modelosJson,
    incluirIndisponiveis,
    incluirSemZdr,
    podarAposentados,
    timeoutMs,
    ttlS,
    permitirHttpLocal,
  };
}

const ehPrincipal = (() => {
  try {
    return process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (ehPrincipal) {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.resolver) {
    // Modo lançador: URL da Lyber é fixa em HTTPS oficial (nunca aceita override de env).
    const res = await resolverPatchParaLancador({
      basePatch: opts.basePatch,
      dshHome: opts.dshHome,
      apiKey: process.env.LYBER_API_KEY || '',
      dshPkg: opts.dshPkg,
      ttlS: opts.ttlS,
      timeoutMs: opts.timeoutMs,
      baseUrl: DEFAULT_LYBER_BASE_URL,
      permitirHttpLocal: false,
    });
    if (res.erro) {
      console.error(`[dsh-lyber-sync] aviso (${res.motivo}): ${res.erro}`);
    }
    // Encerra imediatamente após o flush para não prender o lançador `dsh` por sockets
    // pendentes após cancelamento do AbortController (timeout real de ~3 s).
    process.stdout.write(`${res.patchPath}\n`, () => process.exit(0));
  } else {
    const yamlMod = carregarYaml(opts.dshPkg || localizarPacoteDsh(opts.basePatch));
    const baseTexto = readFileSync(opts.basePatch, 'utf8');
    let origemUsada = 'arquivo';
    let modelosBrutos;
    if (opts.modelosJson) {
      const raw = JSON.parse(readFileSync(opts.modelosJson, 'utf8'));
      modelosBrutos = Array.isArray(raw) ? raw : raw?.data;
      if (!Array.isArray(modelosBrutos)) {
        throw new Error(`JSON inválido em ${opts.modelosJson}: esperado array ou { data: [...] }.`);
      }
    } else {
      const apiKey = opts.origem === 'catalog' ? null : (process.env.LYBER_API_KEY || null);
      const res = await buscarModelosLyber({
        baseUrl: opts.baseUrl,
        apiKey,
        origem: opts.origem,
        timeoutMs: opts.timeoutMs,
        permitirHttpLocal: opts.permitirHttpLocal,
      });
      origemUsada = res.origemUsada;
      modelosBrutos = res.modelosBrutos;
    }

    const resSync = sincronizarModelosNoPatchYaml(baseTexto, modelosBrutos, {
      yamlMod,
      incluirIndisponiveis: opts.incluirIndisponiveis,
      incluirSemZdr: opts.incluirSemZdr,
      podarAposentados: opts.podarAposentados,
    });
    for (const aviso of resSync.avisos) {
      console.error(`[dsh-lyber-sync] AVISO: ${aviso}`);
    }

    const destinoFinal = opts.destino || (opts.dshHome ? join(opts.dshHome, 'cache', 'lyber.patch.yml') : null);
    let estado = resSync.mudou ? 'pendente_dry_run' : 'ja_sincronizado';
    if (opts.aplicar) {
      if (!destinoFinal) {
        throw new Error('Com --aplicar informe --destino <arquivo> ou --dsh-home <pasta>.');
      }
      mkdirSync(dirname(destinoFinal), { recursive: true, mode: 0o700 });
      const cabecalho = `${HEADER_PREFIX}base_sha256=${sha256Hex(baseTexto)} synced_at=${Date.now()}\n`;
      escreverAtomicoSeguro(destinoFinal, cabecalho + resSync.yaml, 0o600);
      estado = 'atualizado';
    }

    console.log(JSON.stringify({
      modo: opts.aplicar ? 'aplicar' : 'dry-run',
      origem: origemUsada,
      base: opts.basePatch,
      destino: destinoFinal,
      total_api: modelosBrutos.length,
      estado,
      mudou: resSync.mudou,
      provedores: resSync.provedores,
      adicionados: resSync.adicionados,
      atualizados: resSync.atualizados,
      mantidos: resSync.mantidos,
      ignoradosIndisponiveis: resSync.ignoradosIndisponiveis,
      ignoradosSemZdr: resSync.ignoradosSemZdr,
      ignoradosSemTools: resSync.ignoradosSemTools,
      aposentados: resSync.aposentados,
      removidos: resSync.removidos,
      preservadosEmUso: resSync.preservadosEmUso,
      avisos: resSync.avisos,
    }, null, 2));
  }
}
