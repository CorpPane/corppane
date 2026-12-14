// Política Trusted Types "nucleo" (CSP_WEB: `trusted-types nucleo`, sem allow-duplicates).
// Único createPolicy('nucleo') executado pelo pacote web (TM-2): n3a-pwa.js e nativo.js pedem daqui.
// Na web só aceita o próprio service worker no caminho versionado «ativos»/<versão>/js/lazy/n3a-sw.js
// (rodada final G: o servidor não tem /sw.js; web.rs CAMINHO_SERVICE_WORKER); dentro do Capacitor ou
// do Tauri aceita também qualquer módulo .js/.mjs sob «ativos», como a política das pontes nativas
// (mobile/ponte, desktop/ponte).

/** Única URL de script da web: o SW versionado (sem query, sem `..`, mesma origem). */
export const RE_URL_SW = /^\/ativos\/v?[0-9a-f]{6,64}\/js\/lazy\/n3a-sw\.js$/;
const ATIVO = /^\/ativos\/[\w./-]+\.m?js$/;
const TORTO = /\/\/|(^|\/)(\.|%2e){1,2}(\/|$)/i;

/** 'desktop' (Tauri), 'android' ou 'ios' (Capacitor nativo); null na web. */
export function plataformaNativa(g = globalThis) {
  const ti = g && g.__TAURI_INTERNALS__;
  if (ti && typeof ti.invoke === 'function') return 'desktop';
  const c = g && g.Capacitor;
  if (!c || typeof c.isNativePlatform !== 'function' || !c.isNativePlatform()) return null;
  const p = typeof c.getPlatform === 'function' ? c.getPlatform() : '';
  return p === 'android' || p === 'ios' ? p : null;
}

export function urlScriptPermitida(u, nativo = false) {
  const s = String(u);
  return RE_URL_SW.test(s) || (nativo && ATIVO.test(s) && !TORTO.test(s));
}

/** Cria a política uma vez e devolve a mesma depois (globalThis.nucleoPoliticaTT). Sem Trusted Types: null. */
export function politicaNucleo(g = globalThis) {
  if (g.nucleoPoliticaTT) return g.nucleoPoliticaTT;
  const tt = g.trustedTypes;
  if (!tt || typeof tt.createPolicy !== 'function') return null;
  const nativo = !!plataformaNativa(g);
  try {
    g.nucleoPoliticaTT = tt.createPolicy('nucleo', {
      createScriptURL: (s) => {
        if (urlScriptPermitida(s, nativo)) return String(s);
        throw new TypeError('URL de script recusada pela política nucleo');
      },
    });
  } catch {
    return null; // já criada fora daqui: quem pediu não registra nada
  }
  return g.nucleoPoliticaTT;
}
