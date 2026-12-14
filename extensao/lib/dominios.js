// Normalização de domínios, validação de URLs (R12 / C7-20 / C7-23) e filtro cross-domain
// de cookies/storage alinhado a crates/navegadores/src/cookies_util.rs.
import { PRODUTO } from './produto.js';

export const MAX_COOKIES_TRANSFER = 500;
export const MAX_COOKIE_VALOR_CHARS = 16_384;
export const MAX_STORAGE_ORIGENS = 6;
export const MAX_STORAGE_BYTES = 512_000;

export const SUFIXOS_COMPOSTOS = new Set([
  'com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'mil.br', 'art.br', 'blog.br', 'ind.br',
  'inf.br', 'jus.br', 'leg.br', 'med.br', 'adv.br', 'eng.br', 'esp.br', 'etc.br', 'far.br',
  'flog.br', 'fnd.br', 'fot.br', 'fst.br', 'g12.br', 'ggf.br', 'imb.br', 'jor.br', 'lel.br',
  'mat.br', 'mus.br', 'not.br', 'ntr.br', 'odo.br', 'ppg.br', 'pro.br', 'psc.br', 'psi.br',
  'qsl.br', 'radio.br', 'rec.br', 'slg.br', 'srv.br', 'taxi.br', 'teo.br', 'tmp.br', 'trd.br',
  'tur.br', 'tv.br', 'vet.br', 'vlog.br', 'wiki.br', 'zlg.br', 'co.uk', 'org.uk', 'ac.uk',
  'gov.uk', 'com.au', 'net.au', 'org.au', 'com.ar', 'com.mx', 'com.co', 'com.pe', 'com.pt',
  'co.jp', 'co.kr', 'co.in', 'com.cn', 'com.hk', 'com.sg', 'com.tw', 'co.nz', 'co.za', 'co.il',
]);

const PARAMS_SENSIVEIS_URL = new Set([
  'token', 'access_token', 'refresh_token', 'id_token', 'code', 'state',
  'key', 'api_key', 'apikey', 'secret', 'password', 'senha', 'auth',
  'authorization', 'session', 'session_id', 'sid', 'ticket', 'bilhete',
]);

function ehRotuloDnsValido(rotulo) {
  if (!rotulo || rotulo.length > 63) return false;
  if (rotulo.startsWith('-') || rotulo.endsWith('-')) return false;
  return /^[a-z0-9-]+$/.test(rotulo);
}

function parsearIpv4(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const octetos = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octetos.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octetos;
}

function ehIpv4PrivadoOuReservado([a, b, c]) {
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24
  if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

export function ehHostPrivadoOuInterno(cru) {
  if (typeof cru !== 'string') return true;
  let host = cru.trim().toLowerCase();
  if (!host) return true;
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  host = host.replace(/\.+$/, '');

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.home.arpa') ||
    host.endsWith('.arpa')
  ) {
    return true;
  }

  // IPv4 decimal ou forma numérica alternativa (octal/hex/inteiro)
  const ipv4 = parsearIpv4(host);
  if (ipv4) return ehIpv4PrivadoOuReservado(ipv4);
  if (/^(?:0x[0-9a-f]+|\d+)$/.test(host)) return true;

  // IPv6 literal
  if (host.includes(':')) {
    if (host === '::' || host === '::1') return true;
    if (host.startsWith('::ffff:') || host.startsWith('64:ff9b:')) return true;
    if (host.startsWith('fc') || host.startsWith('fd')) return true;
    if (/^fe[89ab]/.test(host)) return true;
    if (host.startsWith('ff') || host.startsWith('100::') || host.startsWith('2001:db8:') || host.startsWith('2002:')) return true;
    return true; // conservador contra literais IPv6 sem domínio DNS
  }

  return false;
}

/**
 * Normaliza domínio público válido (espelho de cookies_util::normalizar_dominio).
 * Rejeita IPs, localhost, sufixos internos e sufixos públicos compostos nus (com.br, co.uk, etc.).
 */
export function normalizarDominio(cru) {
  if (typeof cru !== 'string') return null;
  let s = cru.trim().toLowerCase();
  if (!s || s.length > 255) return null;

  if (s.includes('://')) {
    try {
      const u = new URL(s);
      s = u.hostname.toLowerCase();
    } catch {
      return null;
    }
  } else {
    const corte = s.search(/[/?#]/);
    if (corte >= 0) s = s.slice(0, corte);
    if (s.startsWith('[') || s.endsWith(']')) return null;
    const porta = s.indexOf(':');
    if (porta >= 0) s = s.slice(0, porta);
  }

  if (s.startsWith('*.')) s = s.slice(2);
  const limpo = s.replace(/^\.+/, '').replace(/\.+$/, '');
  if (!limpo || limpo.length > 253) return null;
  if (ehHostPrivadoOuInterno(limpo)) return null;
  if (parsearIpv4(limpo)) return null;

  const partes = limpo.split('.');
  if (partes.length < 2) return null;
  if (!partes.every(ehRotuloDnsValido)) return null;

  const tld = partes[partes.length - 1];
  if (tld.length < 2 || !/^[a-z]+$/.test(tld)) return null;
  if (SUFIXOS_COMPOSTOS.has(limpo)) return null;

  return limpo;
}

/** Extrai o domínio registrável (eTLD+1) respeitando os 73 sufixos compostos. */
export function dominioRaiz(cru) {
  const dom = normalizarDominio(cru);
  if (!dom) return null;
  const partes = dom.split('.');
  if (partes.length < 2) return null;
  const ult2 = `${partes[partes.length - 2]}.${partes[partes.length - 1]}`;
  if (SUFIXOS_COMPOSTOS.has(ult2)) {
    if (partes.length < 3) return null;
    return `${partes[partes.length - 3]}.${ult2}`;
  }
  return ult2;
}

/** Confere se `host` é igual ou subdomínio estrito de algum domínio normalizado em `dominios`. */
export function hostCasaComDominios(host, dominios) {
  const h = normalizarDominio(host);
  if (!h || !Array.isArray(dominios)) return false;
  for (const d of dominios) {
    const dn = normalizarDominio(d);
    if (dn && (h === dn || h.endsWith(`.${dn}`))) return true;
  }
  return false;
}

/**
 * Valida URL base do servidor Orquestrador informada no pareamento (C7-20.2).
 * Aceita exclusivamente `https://` ou `http://127.0.0.1[:porta]` local.
 * Rejeita credenciais embutidas, query string, fragmento e HTTP remoto.
 */
export function validarUrlBase(cru) {
  if (typeof cru !== 'string') {
    return { ok: false, erro: `Informe a URL do servidor ${PRODUTO}.` };
  }
  const limpo = cru.trim();
  if (!limpo || limpo.length > 512) {
    return { ok: false, erro: 'URL do servidor vazia ou longa demais.' };
  }
  if (/[\x00-\x1f\x7f]/.test(limpo)) {
    return { ok: false, erro: 'URL do servidor contém caracteres de controle.' };
  }

  let u;
  try {
    u = new URL(limpo);
  } catch {
    return { ok: false, erro: 'URL do servidor inválida.' };
  }

  if (u.username || u.password) {
    return { ok: false, erro: 'URL do servidor não pode conter usuário ou senha.' };
  }
  if (u.search || u.hash) {
    return { ok: false, erro: 'URL do servidor não deve conter parâmetros nem fragmento.' };
  }

  if (u.protocol === 'https:') {
    const host = u.hostname.toLowerCase();
    if (!host) return { ok: false, erro: 'Host ausente na URL HTTPS.' };
    const caminho = u.pathname.replace(/\/+$/, '');
    return { ok: true, url: `${u.origin}${caminho}` };
  }

  if (u.protocol === 'http:') {
    if (u.hostname !== '127.0.0.1') {
      return {
        ok: false,
        erro: 'Conexão HTTP sem TLS só é permitida em http://127.0.0.1:* local. Use https:// para servidores remotos.',
      };
    }
    const caminho = u.pathname.replace(/\/+$/, '');
    return { ok: true, url: `${u.origin}${caminho}` };
  }

  return { ok: false, erro: 'A URL do servidor deve usar https:// (ou http://127.0.0.1:* local).' };
}

/**
 * Normaliza uma entrada adicionada manualmente pela pessoa em `allowlist_transfer`.
 * Aceita domínio público válido (ex.: `cdn.exemplo.org`) ou `127.0.0.1:PORTA` explícito para teste local.
 */
export function normalizarEntradaAllowlist(cru) {
  if (typeof cru !== 'string') return null;
  let s = cru.trim().toLowerCase();
  if (!s || s.length > 255) return null;
  if (s.includes('*')) return null;

  if (s.includes('://')) {
    try {
      const u = new URL(s);
      if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
      if (u.username || u.password) return null;
      s = u.port ? `${u.hostname.toLowerCase()}:${u.port}` : u.hostname.toLowerCase();
    } catch {
      return null;
    }
  } else {
    const corte = s.search(/[/?#]/);
    if (corte >= 0) s = s.slice(0, corte);
  }

  // Permite 127.0.0.1:<porta> explícito para desenvolvimento local (nunca 0.0.0.0 nem 169.254.169.254)
  const localMatch = /^127\.0\.0\.1:(\d{2,5})$/.exec(s);
  if (localMatch) {
    const porta = Number(localMatch[1]);
    if (porta >= 1024 && porta <= 65535) return `127.0.0.1:${porta}`;
    return null;
  }

  return normalizarDominio(s);
}

/** Confere se uma URL `urlObj` está explicitamente autorizada em `allowlistTransfer`. */
export function urlCasaAllowlistTransfer(urlObj, allowlistTransfer) {
  if (!Array.isArray(allowlistTransfer) || allowlistTransfer.length === 0) return false;
  const host = urlObj.hostname.toLowerCase();
  const hostComPorta = urlObj.port ? `${host}:${urlObj.port}` : host;

  for (const raw of allowlistTransfer) {
    const entrada = normalizarEntradaAllowlist(raw);
    if (!entrada) continue;
    if (entrada.startsWith('127.0.0.1:')) {
      if (hostComPorta === entrada) return true;
      continue;
    }
    if (host === entrada || host.endsWith(`.${entrada}`)) return true;
  }
  return false;
}

/**
 * Valida URL para ações `abrir`, `navegar` e `baixar` (C7-22.1).
 * Exige `http:`/`https:`, sem credenciais, e bloqueia destinos privados/internos (R12)
 * salvo quando explicitamente autorizados em `allowlistTransfer`.
 */
export function validarUrlNavegacao(cru, allowlistTransfer = []) {
  if (typeof cru !== 'string' || !cru.trim()) {
    return { ok: false, erro: 'URL ausente.' };
  }
  const limpo = cru.trim();
  if (limpo.length > 4096 || /[\x00-\x1f\x7f]/.test(limpo)) {
    return { ok: false, erro: 'URL inválida.' };
  }
  let u;
  try {
    u = new URL(limpo);
  } catch {
    return { ok: false, erro: 'URL malformada.' };
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { ok: false, erro: 'Apenas URLs http:// ou https:// são permitidas.' };
  }
  if (u.username || u.password) {
    return { ok: false, erro: 'URL com credenciais embutidas não é permitida.' };
  }
  const autorizadoAllowlist = urlCasaAllowlistTransfer(u, allowlistTransfer);
  if (ehHostPrivadoOuInterno(u.hostname) && !autorizadoAllowlist) {
    return {
      ok: false,
      erro: 'Destino privado, loopback ou interno bloqueado pela política R12.',
    };
  }
  return {
    ok: true,
    url: u.toString(),
    host: u.hostname.toLowerCase(),
    dominioRaiz: dominioRaiz(u.hostname) || u.hostname.toLowerCase(),
  };
}

/**
 * Valida URL para `transferir_arquivo` (C7-20.2 / C7-22.1): fail-closed.
 * `allowlist_transfer` nasce vazia (`[]`), bloqueando qualquer transferência até autorização explícita.
 */
export function validarUrlTransferencia(cru, allowlistTransfer = []) {
  const base = validarUrlNavegacao(cru, allowlistTransfer);
  if (!base.ok) return base;
  const u = new URL(base.url);
  if (!urlCasaAllowlistTransfer(u, allowlistTransfer)) {
    return {
      ok: false,
      erro: 'Destino de transferência não autorizado em allowlist_transfer (lista vazia ou domínio ausente).',
    };
  }
  return base;
}

/** Remove credenciais, fragmento e parâmetros sensíveis antes de enviar URL em telemetria/pulso. */
export function sanitizarUrlParaTelemetria(cru) {
  if (typeof cru !== 'string' || !cru.trim()) return '';
  try {
    const u = new URL(cru.trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return `${u.protocol}//`;
    u.username = '';
    u.password = '';
    u.hash = '';
    for (const chave of [...u.searchParams.keys()]) {
      if (PARAMS_SENSIVEIS_URL.has(chave.toLowerCase())) {
        u.searchParams.delete(chave);
      }
    }
    return u.toString().slice(0, 512);
  } catch {
    return '';
  }
}

function mapearSameSite(cru) {
  if (typeof cru !== 'string') return undefined;
  const v = cru.trim().toLowerCase();
  if (v === 'strict') return 'Strict';
  if (v === 'lax') return 'Lax';
  if (v === 'none' || v === 'no_restriction') return 'None';
  return undefined;
}

function limparControle(s) {
  return String(s || '').replace(/[\r\n\0]/g, '');
}

/**
 * Filtra e sanitiza cookies vindos de `chrome.cookies.getAll` respeitando C7-23:
 * - quando `apenasMetadados !== false`, o campo `value` NUNCA é copiado nem retornado;
 * - todo cookie fora dos `dominios` pedidos (cross-domain) é descartado;
 * - aplica teto de 500 cookies e 16.384 chars/valor.
 */
export function filtrarCookiesPorDominios(cookiesBrutos, dominios, apenasMetadados = true) {
  if (!Array.isArray(cookiesBrutos)) return [];
  const domsNorm = Array.isArray(dominios)
    ? dominios.map(normalizarDominio).filter(Boolean)
    : [];
  const filtrarPorDominio = domsNorm.length > 0;
  const out = [];

  for (const item of cookiesBrutos) {
    if (out.length >= MAX_COOKIES_TRANSFER) break;
    if (!item || typeof item !== 'object') continue;
    const name = limparControle(item.name).trim();
    if (!name || name.length > 256) continue;

    const domainRaw = typeof item.domain === 'string' ? item.domain.trim() : '';
    const tinhaPonto = domainRaw.startsWith('.');
    const domainNorm = normalizarDominio(domainRaw);
    if (!domainNorm) continue;
    if (filtrarPorDominio && !hostCasaComDominios(domainNorm, domsNorm)) continue;

    const domain = tinhaPonto ? `.${domainNorm}` : domainNorm;
    const pathLimpo = limparControle(item.path || '/');
    const path = pathLimpo.startsWith('/') && pathLimpo.length <= 1024 ? pathLimpo : '/';
    const sameSite = mapearSameSite(item.sameSite);
    const httpOnly = Boolean(item.httpOnly);
    const hostOnly = typeof item.hostOnly === 'boolean' ? item.hostOnly : !tinhaPonto;
    let secure = Boolean(item.secure);
    if (name.startsWith('__Host-') || name.startsWith('__Secure-') || sameSite === 'None') {
      secure = true;
    }

    const expRaw = typeof item.expires === 'number' ? item.expires : item.expirationDate;
    const temExp = typeof expRaw === 'number' && Number.isFinite(expRaw) && expRaw > 0;
    const session = item.session === true || !temExp;
    const expires = session ? undefined : Math.floor(expRaw);

    const registro = {
      name,
      domain,
      path,
      secure,
      httpOnly,
      hostOnly,
      session,
    };
    if (sameSite) registro.sameSite = sameSite;
    if (expires !== undefined) registro.expires = expires;

    if (apenasMetadados === false) {
      const valCru = typeof item.value === 'string' ? item.value : '';
      if (valCru.length > MAX_COOKIE_VALOR_CHARS) continue;
      registro.value = limparControle(valCru);
    }

    out.push(registro);
  }

  return out;
}

/** Filtra entradas de localStorage por origem/domínio com tetos C7-23 (<= 6 origens, <= 512 KB). */
export function filtrarStoragePorDominios(origensBrutas, dominios) {
  if (!Array.isArray(origensBrutas) || !Array.isArray(dominios) || dominios.length === 0) {
    return [];
  }
  const domsNorm = dominios.map(normalizarDominio).filter(Boolean);
  if (domsNorm.length === 0) return [];

  const out = [];
  const vistas = new Set();
  let bytesTotal = 0;

  for (const item of origensBrutas) {
    if (out.length >= MAX_STORAGE_ORIGENS || bytesTotal >= MAX_STORAGE_BYTES) break;
    if (!item || typeof item !== 'object' || typeof item.origin !== 'string') continue;

    let u;
    try {
      u = new URL(item.origin.trim());
    } catch {
      continue;
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') continue;
    if (u.username || u.password) continue;

    const hostNorm = normalizarDominio(u.hostname);
    if (!hostNorm || !hostCasaComDominios(hostNorm, domsNorm)) continue;
    const origin = u.port ? `${u.protocol}//${hostNorm}:${u.port}` : `${u.protocol}//${hostNorm}`;
    if (vistas.has(origin)) continue;
    vistas.add(origin);

    const ls = item.localStorage;
    if (!ls || typeof ls !== 'object') continue;
    const mapa = {};
    let qtd = 0;
    for (const [k, v] of Object.entries(ls)) {
      if (!k || k.length > 256 || typeof v !== 'string') continue;
      const peso = k.length + v.length;
      if (bytesTotal + peso > MAX_STORAGE_BYTES) break;
      bytesTotal += peso;
      mapa[k] = v;
      qtd++;
    }
    if (qtd > 0) {
      out.push({ origin, localStorage: mapa });
    }
  }

  return out;
}
