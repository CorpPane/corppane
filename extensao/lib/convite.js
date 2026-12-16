// Leitura e verificação criptográfica Ed25519 do link/convite de conexão da Extensão Chrome
// (`corppane-chrome:1.<payload>.<sig>` ou `https://<servidor>/#corppane-chrome:1.<payload>.<sig>`).
// Compatível 1:1 com `crates/servico/src/convite.rs` e `crates/servico/src/c7_extensao.rs`.

import { validarUrlBase } from './dominios.js';

export const PREFIXO_CONVITE_CHROME = 'corppane-chrome:';
export const VERSAO_CONVITE_CHROME = '1';
export const DOMINIO_ASSINATURA_CONVITE = 'corppane-chrome-convite\0v1\0';
export const DOMINIO_ASSINATURA_PAREAR = 'corppane-chrome-parear\0v1\0';
export const MAX_TAMANHO_CONVITE = 4096;

const RE_BASE64URL = /^[A-Za-z0-9_-]+$/;
const RE_SEGREDO_CPC = /^CPC-[A-Za-z0-9_-]{43}$/;

export function decodificarBase64Url(str) {
  if (typeof str !== 'string' || !str || !RE_BASE64URL.test(str)) return null;
  if (str.length % 4 === 1) return null;
  const pad = (4 - (str.length % 4)) % 4;
  const b64 = `${str.replace(/-/g, '+').replace(/_/g, '/')}${'='.repeat(pad)}`;
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export function codificarBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Gera nonce aleatório CSPRNG de 192 bits (32 chars base64url) para prova mútua do servidor. */
export function gerarNonceExtensao() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return codificarBase64Url(bytes);
}

/** Resumo SHA-256 em hexadecimal minúsculo (compatível com `util::sha256_hex` do servidor). */
export async function sha256Hex(texto) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(texto ?? '')));
  const arr = new Uint8Array(buf);
  let hex = '';
  for (let i = 0; i < arr.length; i += 1) hex += arr[i].toString(16).padStart(2, '0');
  return hex;
}

/** Verifica assinatura Ed25519 via WebCrypto (fail-closed em chave/assinatura/suporte inválidos). */
export async function verificarEd25519(chavePubBytes, assinaturaBytes, mensagemBytes) {
  if (!(chavePubBytes instanceof Uint8Array) || chavePubBytes.length !== 32) return false;
  if (!(assinaturaBytes instanceof Uint8Array) || assinaturaBytes.length !== 64) return false;
  if (!(mensagemBytes instanceof Uint8Array)) return false;
  if (typeof crypto === 'undefined' || !crypto.subtle) return false;
  try {
    const key = await crypto.subtle.importKey('raw', chavePubBytes, { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify('Ed25519', key, assinaturaBytes, mensagemBytes);
  } catch {
    return false;
  }
}

/**
 * Extrai a chave `corppane-chrome:1...` a partir de texto bruto ou URL `https://<host>/#corppane-chrome:1...`.
 * Quando vier em URL, retorna também `origemLink` para conferir igualdade com `payload.u`.
 */
export function extrairTextoConvite(entrada) {
  if (typeof entrada !== 'string') return null;
  const limpo = entrada.trim();
  if (!limpo || limpo.length > MAX_TAMANHO_CONVITE) return null;

  if (limpo.toLowerCase().startsWith(PREFIXO_CONVITE_CHROME)) {
    return {
      textoConvite: `${PREFIXO_CONVITE_CHROME}${limpo.slice(PREFIXO_CONVITE_CHROME.length)}`,
      origemLink: null,
    };
  }

  if (/^https?:\/\//i.test(limpo)) {
    try {
      const u = new URL(limpo);
      if (!u.hash) return null;
      let frag = u.hash.slice(1).trim();
      if (frag.toLowerCase().startsWith('convite=')) frag = frag.slice('convite='.length).trim();
      if (!frag.toLowerCase().startsWith(PREFIXO_CONVITE_CHROME)) return null;
      return {
        textoConvite: `${PREFIXO_CONVITE_CHROME}${frag.slice(PREFIXO_CONVITE_CHROME.length)}`,
        origemLink: u.origin,
      };
    } catch {
      return null;
    }
  }

  return null;
}

/** Identifica rapidamente se o texto parece um link ou chave criptográfica `corppane-chrome:`. */
export function pareceConviteCripto(entrada) {
  if (typeof entrada !== 'string') return false;
  const s = entrada.trim().toLowerCase();
  return s.startsWith(PREFIXO_CONVITE_CHROME) || s.includes(`#${PREFIXO_CONVITE_CHROME}`) || s.includes(`#convite=${PREFIXO_CONVITE_CHROME}`);
}

/**
 * Faz parsing estrito, valida URL, confere assinatura Ed25519 e expiração de um link/chave
 * de conexão da Extensão Chrome.
 */
export async function parsearEVerificarConvite(entrada, agoraMs = Date.now()) {
  if (typeof entrada !== 'string' || !entrada.trim()) {
    return { ok: false, codigo: 'extensao.convite_invalido', erro: 'Cole o link ou chave de conexão do CorpPane.' };
  }
  if (entrada.trim().length > MAX_TAMANHO_CONVITE) {
    return { ok: false, codigo: 'extensao.convite_invalido', erro: 'Link ou chave de conexão longo demais.' };
  }

  const extraido = extrairTextoConvite(entrada);
  if (!extraido) {
    return {
      ok: false,
      codigo: 'extensao.convite_invalido',
      erro: 'Formato inválido. Cole o link completo ou a chave corppane-chrome:1...',
    };
  }

  const corpo = extraido.textoConvite.slice(PREFIXO_CONVITE_CHROME.length);
  const partes = corpo.split('.');
  if (partes.length !== 3) {
    return { ok: false, codigo: 'extensao.convite_invalido', erro: 'Link ou chave de conexão incompleto ou malformado.' };
  }

  const [versao, payloadB64, sigB64] = partes;
  if (versao !== VERSAO_CONVITE_CHROME) {
    return {
      ok: false,
      codigo: 'extensao.convite_versao',
      erro: `Versão do link de conexão (${versao}) não suportada; atualize a extensão.`,
    };
  }

  const payloadBytes = decodificarBase64Url(payloadB64);
  const sigBytes = decodificarBase64Url(sigB64);
  if (!payloadBytes || !sigBytes || sigBytes.length !== 64) {
    return { ok: false, codigo: 'extensao.convite_invalido', erro: 'Assinatura ou carga do link de conexão ilegível.' };
  }

  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch {
    return { ok: false, codigo: 'extensao.convite_invalido', erro: 'Dados do link de conexão corrompidos.' };
  }

  if (!payload || typeof payload !== 'object' || Array.isArray(payload) || payload.v !== 1) {
    return { ok: false, codigo: 'extensao.convite_invalido', erro: 'Estrutura do link de conexão inválida.' };
  }

  const vUrl = validarUrlBase(payload.u);
  if (!vUrl.ok) {
    return { ok: false, codigo: 'extensao.convite_url_invalida', erro: `Servidor inválido no link: ${vUrl.erro}` };
  }

  if (extraido.origemLink) {
    const origemPayload = new URL(vUrl.url).origin;
    if (origemPayload !== extraido.origemLink) {
      return {
        ok: false,
        codigo: 'extensao.convite_origem_divergente',
        erro: 'O endereço do link não corresponde ao servidor assinado na chave. Conexão bloqueada.',
      };
    }
  }

  if (typeof payload.s !== 'string' || !RE_SEGREDO_CPC.test(payload.s)) {
    return { ok: false, codigo: 'extensao.convite_invalido', erro: 'Segredo de pareamento ausente ou inválido no link.' };
  }

  const chavePubBytes = decodificarBase64Url(payload.k);
  if (!chavePubBytes || chavePubBytes.length !== 32) {
    return { ok: false, codigo: 'extensao.convite_invalido', erro: 'Chave pública do servidor inválida no link.' };
  }

  if (typeof payload.e !== 'number' || !Number.isSafeInteger(payload.e) || payload.e <= 0) {
    return { ok: false, codigo: 'extensao.convite_invalido', erro: 'Validade ausente ou inválida no link.' };
  }

  const msgBytes = new TextEncoder().encode(`${DOMINIO_ASSINATURA_CONVITE}${payloadB64}`);
  const assinaturaOk = await verificarEd25519(chavePubBytes, sigBytes, msgBytes);
  if (!assinaturaOk) {
    return {
      ok: false,
      codigo: 'extensao.convite_assinatura_invalida',
      erro: 'Assinatura Ed25519 do link de conexão inválida ou adulterada.',
    };
  }

  if (payload.e <= agoraMs) {
    return {
      ok: false,
      codigo: 'extensao.convite_expirado',
      erro: 'Este link de conexão expirou. Gere um novo link no portal.',
    };
  }

  return {
    ok: true,
    urlBase: vUrl.url,
    codigo: payload.s,
    chaveServidorB64: payload.k,
    impressao: payload.k.slice(0, 12),
    expiraEm: payload.e,
    nomeSugerido: typeof payload.n === 'string' ? payload.n.trim().slice(0, 80) : '',
    sessaoId: Number.isInteger(payload.sid) && payload.sid > 0 ? payload.sid : null,
  };
}

/** Verifica a prova criptográfica `prova_servidor` devolvida pelo servidor em `POST /extensao/parear`. */
export async function verificarProvaServidor({
  chaveServidorB64,
  codigo,
  nonceExtensao,
  token,
  provaServidorB64,
}) {
  const pk = decodificarBase64Url(chaveServidorB64);
  const sig = decodificarBase64Url(provaServidorB64);
  if (!pk || pk.length !== 32 || !sig || sig.length !== 64) return false;
  if (typeof codigo !== 'string' || !codigo || typeof nonceExtensao !== 'string' || !nonceExtensao) return false;
  if (typeof token !== 'string' || !token) return false;

  const [hashCod, hashTok] = await Promise.all([sha256Hex(codigo), sha256Hex(token)]);
  const msg = `${DOMINIO_ASSINATURA_PAREAR}${hashCod}\0${nonceExtensao}\0${hashTok}`;
  return verificarEd25519(pk, sig, new TextEncoder().encode(msg));
}
