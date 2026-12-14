// TM-2: ponte window.orquestradorNativo carregada sob demanda, só dentro do Capacitor (Android/iOS)
// ou do Tauri (desktop). O contrato vem das cascas, copiado byte a byte: nativo-mobile.js =
// mobile/ponte/nativo-contrato.mjs e nativo-desktop.js = desktop/ponte/nativo-desktop.mjs (teste confere).
// Daqui só se chama criarPonteNativa; a política Trusted Types "nucleo" sai só de tt-nucleo.js.
import { plataformaNativa, politicaNucleo } from './tt-nucleo.js';

export const EVENTOS_NATIVOS = Object.freeze(['push:abrir', 'share:recebido', 'app:retomou', 'app:segundo_plano', 'app:rede_mudou', 'app:sessao_revogada', 'app:fechar_solicitado']);
// O que OrquestradorBridgePlugin (Android e iOS) atende hoje; o resto cai no fallback web do contrato.
export const CAPACIDADES_MOBILE = Object.freeze({ http_nativo: true, abrir_externo: true, tela_segura: true, clipboard_sensivel: true });
const TEMPO_MS = 15000;
// Nível 3 (R4b, R5-3): 120 s (>= TTL do desafio, teste); quem desiste cancela a tentativa (id da chamada).
const NIVEL3 = 'auth.confirmarNivel3';
const prazoDe = (m) => (m === NIVEL3 ? 120000 : TEMPO_MS);
const n3 = (m, a, id) => (m === NIVEL3 && a && typeof a.desafio_id === 'string' ? { desafio_id: a.desafio_id, tentativa: id } : null);

const lerJson = (x) => {
  if (typeof x !== 'string') return x;
  try { return JSON.parse(x); } catch { return { ok: false, erro: 'json_invalido' }; }
};
const falhou = (r) => r && r.ok === false && r.erro && r.status === undefined;
// Id imprevisível (R3 N-5): randomUUID quando há; senão tempo + aleatório.
let seqId = 0;
const novoId = () => {
  const c = globalThis.crypto;
  return c && typeof c.randomUUID === 'function' ? c.randomUUID() : `p${Date.now().toString(36)}${(++seqId).toString(36)}${Math.random().toString(36).slice(2, 10)}`;
};

/**
 * Android (R4): canal `orquestradorNativoCanal`; a casca devolve `ponte_id` = `id` (várias em voo).
 * Casca antiga (sem `ponte_id`) e até a 1ª resposta: uma por vez; após o teto (prazo + 45 s) a resposta
 * vira órfã e tudo falha com ponte_travada_recarregue até ela chegar. Nunca troca respostas.
 */
export function transporteAndroid(g) {
  const canal = g.orquestradorNativoCanal;
  if (!canal || typeof canal.postMessage !== 'function') return null;
  const emVoo = new Map(); // id -> entregar(resposta)
  let comId = false;
  let vez = null; // sem id: { id, soltar } da única chamada em voo
  let fila = Promise.resolve();
  const soltarVez = (id) => { if (vez && vez.id === id) { const v = vez; vez = null; v.soltar(); } };
  const receber = (ev) => {
    const r = lerJson(ev && ev.data);
    let id = r && typeof r.ponte_id === 'string' ? r.ponte_id : null;
    if (id) {
      if (!emVoo.has(id) && !(vez && vez.id === id)) return; // R4-2
      comId = true;
      delete r.ponte_id;
    } else if (comId || !vez) return; // sem dono certo: descarta
    else id = vez.id;
    const p = emVoo.get(id);
    emVoo.delete(id);
    soltarVez(id);
    if (p) p(r);
  };
  if (typeof canal.addEventListener === 'function') canal.addEventListener('message', receber);
  else canal.onmessage = receber;
  const enviar = (id, metodo, args) => new Promise((ok, falha) => {
    const c = n3(metodo, args, id);
    const t = setTimeout(() => {
      emVoo.delete(id);
      falha(new Error('ponte_tempo'));
      // Só com id: na casca antiga a resposta do cancelamento cairia na chamada em voo.
      if (c && comId) enviar(novoId(), 'auth.cancelarNivel3', c).catch(() => {});
    }, prazoDe(metodo));
    emVoo.set(id, (r) => { clearTimeout(t); if (falhou(r)) falha(new Error(String(r.erro))); else ok(r); });
    try { canal.postMessage(JSON.stringify({ plugin: 'OrquestradorBridge', metodo, args: c || args || {}, id })); }
    catch (e) { clearTimeout(t); emVoo.delete(id); soltarVez(id); falha(e); }
  });
  return (metodo, args) => {
    if (comId) return enviar(novoId(), metodo, args);
    let dar;
    const res = new Promise((ok, falha) => { dar = { ok, falha }; });
    fila = fila.then(() => new Promise((solto) => {
      // R4-1: resposta da vez ainda devida após o teto: nada sai.
      if (vez && vez.orfa) { dar.falha(new Error('ponte_travada_recarregue')); solto(); return; }
      const id = novoId();
      if (!comId) {
        const teto = setTimeout(() => { if (vez && vez.id === id) { vez.orfa = true; solto(); } }, prazoDe(metodo) + 45000);
        vez = { id, soltar: () => { clearTimeout(teto); solto(); } };
      } else solto();
      enviar(id, metodo, args).then(dar.ok, dar.falha);
    }));
    return res;
  };
}

/** iOS: CustomEvent orq:ponte:req/orq:ponte:resp com id (script do mundo isolado, só em capacitor://localhost). */
export function transporteIos(g) {
  if (typeof g.addEventListener !== 'function' || typeof g.dispatchEvent !== 'function' || typeof g.CustomEvent !== 'function') return null;
  const esperando = new Map();
  g.addEventListener('orq:ponte:resp', (ev) => {
    const d = ev && ev.detail;
    const p = d && esperando.get(d.id);
    if (!p) return;
    esperando.delete(d.id);
    clearTimeout(p.t);
    if (d.ok) p.ok(lerJson(d.dados));
    else p.falha(new Error(String(d.erro || 'erro_ponte')));
  });
  const invocar = (metodo, args) => new Promise((ok, falha) => {
    const id = novoId();
    const c = n3(metodo, args, id);
    const t = setTimeout(() => {
      esperando.delete(id);
      falha(new Error('ponte_tempo'));
      if (c) invocar('auth.cancelarNivel3', c).catch(() => {});
    }, prazoDe(metodo));
    esperando.set(id, { ok, falha, t });
    g.dispatchEvent(new g.CustomEvent('orq:ponte:req', { detail: { id, metodo, args: c || args || {} } }));
  });
  return invocar;
}

function assinarEventosCapacitor(g, em) {
  const pl = g.Capacitor && g.Capacitor.Plugins && g.Capacitor.Plugins.OrquestradorBridge;
  if (!pl || typeof pl.addListener !== 'function') return;
  for (const e of EVENTOS_NATIVOS) {
    try { Promise.resolve(pl.addListener(e, (d) => em(e, d))).catch(() => {}); } catch { /* evento opcional */ }
  }
}

/** Instala window.orquestradorNativo (uma vez). Na web devolve null sem baixar nada além deste arquivo. */
export async function iniciarNativo(g = globalThis) {
  const plat = plataformaNativa(g);
  if (!plat) return null;
  if (g.orquestradorNativo) return g.orquestradorNativo;
  politicaNucleo(g);
  let ponte;
  if (plat === 'desktop') {
    const m = await import('./nativo-desktop.js');
    ponte = m.criarPonteNativa({ globalObj: g, plataforma: 'desktop' });
  } else {
    const invocar = plat === 'android' ? transporteAndroid(g) : transporteIos(g);
    if (!invocar) return null;
    // R5-4: sonda o tipo de casca já no início, para o Nível 3 nunca ser a 1ª chamada (sem cancelamento).
    if (plat === 'android') invocar('auth.estadoSessao').catch(() => {});
    const m = await import('./nativo-mobile.js');
    ponte = m.criarPonteNativa({
      globalObj: g,
      plataforma: plat,
      capacidades: CAPACIDADES_MOBILE,
      transporte: { invocar, assinarEventos: (em) => assinarEventosCapacitor(g, em) },
    });
  }
  if (!g.orquestradorNativo) Object.defineProperty(g, 'orquestradorNativo', { value: ponte });
  return g.orquestradorNativo;
}
