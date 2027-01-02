// N3-A · app instalável (W-99..W-101 + EM-N3c): registra o service worker versionado
// «ativos»/<versão>/js/lazy/n3a-sw.js com escopo "/" (o servidor manda Service-Worker-Allowed: /
// só nesse ativo; web.rs CAMINHO_SERVICE_WORKER), sob Trusted Types (política "nucleo" de
// tt-nucleo.js), inscreve e cancela o Web Push (GET /api/v1/push/vapid, POST/DELETE
// /api/v1/push/inscricoes), lê e apaga o rascunho do Share Target e limpa tudo no sair/401.
// Nenhum dado de conversa fica em cache: isso é regra do próprio n3a-sw.js.

import { api, chamar, novaChave, enc, ErroApi, cabecalhosAuth, aoVersaoAtivos, versaoAtivos as versaoAtivosServidor, ehErroImportModulo } from '../api.js';
import { h, botao } from '../dom.js';
import { avisar } from '../dialogos.js';
import { PRODUTO } from '../util.js';
import { estado, ouvir, emitir, logado, marcarSessaoLida } from '../estado.js';
import { buscarDelta, numCursor, esquecerLeituras, marcarLeitura } from './n3a-leituras.js';
import { politicaNucleo, RE_URL_SW } from './tt-nucleo.js';

export { RE_URL_SW };

export const BANCO = 'nucleo-n3a';

/**
 * Segmento de versão dos ativos, tirado do caminho deste módulo: o servidor Rust serve os
 * ativos sob o segmento <hex> logo depois de "ativos" (web.rs); aceita também v<hex>.
 * Devolve o segmento como veio.
 */
export function versaoAtivos(url = import.meta.url) {
  const m = /\/ativos\/(v?[0-9a-f]{6,64})\//.exec(String(url));
  return m ? m[1] : '';
}

/** URL do service worker para a versão `v` dos ativos (sem versão, nada: ativo só com versão). */
export function caminhoDoSw(v) {
  return v ? `${['', 'ativos', v].join('/')}/js/lazy/n3a-sw.js` : '';
}

/** O SW versionado pela política Trusted Types "nucleo" (única, de tt-nucleo.js; TM-2). */
export function urlDoSw(v) {
  const u = caminhoDoSw(v);
  if (!u) return null;
  const tt = typeof window !== 'undefined' && window.trustedTypes;
  if (!tt || typeof tt.createPolicy !== 'function') return u;
  const politica = politicaNucleo(globalThis);
  if (!politica) return null; // política já criada por outro módulo sem expor: não registra
  try {
    return politica.createScriptURL(u);
  } catch {
    return null;
  }
}

/**
 * Registra o service worker (idempotente). Devolve o registro ou null. Versão nova dos ativos =
 * URL nova no mesmo escopo "/": o registro é atualizado para o script novo, que instala, assume
 * (skipWaiting + clients.claim) e apaga os caches orq-* da versão anterior.
 */
let melhoriasLigadas = false;
let observadoresAppLigados = false;
let versaoDispensada = '';
let versaoBaseSemAtivo = '';
let versaoSwAtualizada = '';
let avisoModuloExibido = '';
let verificandoVersao = null;

const normVersao = (v) => (typeof v === 'string' ? v.trim().replace(/^v/, '').toLowerCase() : '');

function carregarCss(id, arquivo, doc = typeof document !== 'undefined' ? document : null) {
  if (!doc || typeof doc.getElementById !== 'function' || doc.getElementById(id)) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', {
    id,
    rel: 'stylesheet',
    href: new URL(`../../css/lazy/${arquivo}`, import.meta.url).href,
  });
  if (doc.head) doc.head.append(link);
}

function garantirCssN3a(doc = typeof document !== 'undefined' ? document : null) {
  carregarCss('css-lazy-n3a', 'n3a.css', doc);
}

/** Versão dos ativos carregada nesta aba (do próprio módulo ou dos links/scripts da página). */
export function versaoPagina(doc = typeof document !== 'undefined' ? document : null, url = import.meta.url) {
  const direta = normVersao(versaoAtivos(url));
  if (direta) return direta;
  if (doc && typeof doc.querySelectorAll === 'function') {
    for (const sel of ['script[src]', 'link[href]']) {
      for (const el of doc.querySelectorAll(sel)) {
        const ref = el.getAttribute('src') || el.getAttribute('href') || '';
        const v = normVersao(versaoAtivos(ref));
        if (v) return v;
      }
    }
  }
  return '';
}

/** Ação de recarregar a página (substituível nos testes unitários). */
export const acoesPagina = {
  recarregar: () => {
    if (typeof window !== 'undefined' && window.location && typeof window.location.reload === 'function') {
      window.location.reload();
    }
  },
};

function pedirAtualizacaoSwERecarregar() {
  if (typeof navigator !== 'undefined' && navigator.serviceWorker && typeof navigator.serviceWorker.getRegistration === 'function') {
    navigator.serviceWorker.getRegistration('/').then((r) => r && r.update()).catch(() => {});
  }
  acoesPagina.recarregar();
}

/** Mostra (idempotente) o banner discreto de nova versão no topo do workspace. */
export function mostrarAvisoVersaoNova(versaoNova, { doc = typeof document !== 'undefined' ? document : null } = {}) {
  const vNova = normVersao(versaoNova);
  if (!vNova || !doc || typeof doc.getElementById !== 'function') return null;
  if (versaoDispensada && versaoDispensada === vNova) return null;
  garantirCssN3a(doc);
  const ja = doc.getElementById('faixa-atualizacao');
  if (ja) {
    ja.setAttribute('data-versao-nova', vNova);
    ja.hidden = false;
    return ja;
  }
  const btRecarregar = botao('Recarregar', {
    classe: 'primario pequeno n3a-atualizacao-bt',
    'data-acao': 'recarregar-atualizacao',
  }, () => pedirAtualizacaoSwERecarregar());
  const btDepois = botao('Depois', {
    classe: 'fantasma pequeno n3a-atualizacao-disp',
    'data-acao': 'dispensar-atualizacao',
    rotuloAria: 'Dispensar aviso de atualização',
  }, () => {
    versaoDispensada = faixa.getAttribute('data-versao-nova') || vNova;
    faixa.hidden = true;
  });
  const faixa = h('div.faixa.marca.n3a-faixa-atualizacao', {
    id: 'faixa-atualizacao',
    role: 'status',
    'aria-live': 'polite',
    'data-versao-nova': vNova,
  },
    h('span.faixa-tit.n3a-atualizacao-txt', `O ${PRODUTO} foi atualizado`),
    h('div.n3a-atualizacao-acoes', btRecarregar, btDepois),
  );
  const faixaGlobal = doc.getElementById('faixa-global');
  const workspace = doc.getElementById('workspace');
  if (faixaGlobal && faixaGlobal.parentNode) {
    if (typeof faixaGlobal.after === 'function') faixaGlobal.after(faixa);
    else if (typeof faixaGlobal.parentNode.insertBefore === 'function') faixaGlobal.parentNode.insertBefore(faixa, faixaGlobal.nextSibling);
    else faixaGlobal.parentNode.append(faixa);
  } else if (workspace) {
    if (typeof workspace.prepend === 'function') workspace.prepend(faixa);
    else workspace.append(faixa);
  } else if (doc.body) {
    if (typeof doc.body.prepend === 'function') doc.body.prepend(faixa);
    else doc.body.append(faixa);
  }
  return faixa;
}

/** Remove o banner de atualização e limpa o estado efêmero (usado em sair/401 e testes). */
export function esconderAvisoVersaoNova(doc = typeof document !== 'undefined' ? document : null) {
  versaoDispensada = '';
  versaoBaseSemAtivo = '';
  versaoSwAtualizada = '';
  avisoModuloExibido = '';
  if (!doc || typeof doc.getElementById !== 'function') return;
  const el = doc.getElementById('faixa-atualizacao');
  if (el) el.remove();
}

/**
 * Compara a versão remota informada pelo servidor (`X-Versao-Ativos`, `/atual` ou `/delta`)
 * com a versão desta aba. Atualiza o SW (uma vez por versão) e mostra o banner quando muda.
 */
export function aplicarVersaoRemota(remotaBruta, {
  doc = typeof document !== 'undefined' ? document : null,
  versaoLocal = versaoPagina(doc),
  forcar = false,
} = {}) {
  const remota = normVersao(remotaBruta);
  let local = normVersao(versaoLocal);
  if (!local) {
    if (!versaoBaseSemAtivo && remota) versaoBaseSemAtivo = remota;
    local = versaoBaseSemAtivo;
  }
  if (!remota || !local) return { mudou: false, versaoLocal: local, versaoRemota: remota };
  if (remota !== local) {
    if (forcar) versaoDispensada = '';
    if (pushDisponivel() && versaoSwAtualizada !== remota) {
      versaoSwAtualizada = remota;
      navigator.serviceWorker.getRegistration('/').then((r) => r && r.update()).catch(() => {});
    }
    mostrarAvisoVersaoNova(remota, { doc });
    return { mudou: true, versaoLocal: local, versaoRemota: remota };
  }
  // o servidor voltou para a versão desta aba (atualização desfeita): não há o que recarregar
  const faixa = doc && typeof doc.getElementById === 'function' ? doc.getElementById('faixa-atualizacao') : null;
  if (faixa) faixa.hidden = true;
  return { mudou: false, versaoLocal: local, versaoRemota: remota };
}

/**
 * Consulta `api.atual()` e compara `versao_ativos` com a versão carregada na página.
 * Disparada em `fluxo-aberto` (reconexão SSE após atualização do servidor) e em falha de módulo lazy.
 */
export async function verificarVersaoAtual({
  consultar = () => api.atual(),
  versaoLocal = versaoPagina(),
  doc = typeof document !== 'undefined' ? document : null,
  forcarBanner = false,
} = {}) {
  if (!logado()) return { mudou: false, versaoLocal: normVersao(versaoLocal), versaoRemota: '' };
  if (verificandoVersao) return verificandoVersao;
  verificandoVersao = (async () => {
    try {
      const { dados } = await consultar();
      return aplicarVersaoRemota(dados && dados.versao_ativos, { doc, versaoLocal, forcar: forcarBanner });
    } catch {
      return { mudou: false, versaoLocal: normVersao(versaoLocal), versaoRemota: '' };
    } finally {
      verificandoVersao = null;
    }
  })();
  return verificandoVersao;
}

/**
 * Quando um `import()` dinâmico de módulo lazy falha (ex.: 404 em `ativos/<hash-antigo>/js/lazy/...`
 * após deploy), verifica se o servidor já está em versão nova e reexibe o banner de atualização
 * mesmo que a pessoa tenha clicado em "Depois" antes.
 */
export async function tratarModuloLazyFalhou({
  erro = null,
  doc = typeof document !== 'undefined' ? document : null,
  versaoLocal,
  consultar,
  avisarFn = avisar,
  avisarUnico = false,
} = {}) {
  const txtErro = typeof erro === 'string' ? erro : `${erro?.message || ''} ${erro?.stack || ''}`;
  const vUrl = normVersao(versaoAtivos(txtErro));
  const vLocal = normVersao(versaoLocal) || versaoPagina(doc) || vUrl;
  const vSrv = normVersao(versaoAtivosServidor);
  const res = (vSrv && vLocal && vSrv !== vLocal)
    ? aplicarVersaoRemota(vSrv, { doc, versaoLocal: vLocal, forcar: true })
    : await verificarVersaoAtual({ consultar, versaoLocal: vLocal, doc, forcarBanner: true });
  if (res.mudou && avisarUnico && avisoModuloExibido !== res.versaoRemota) {
    avisoModuloExibido = res.versaoRemota;
    try {
      avisarFn(`O ${PRODUTO} foi atualizado. Recarregue a página para continuar.`, true);
    } catch {}
  }
  return res;
}

/** True em app instalado (PWA standalone/fullscreen/minimal-ui, iOS standalone, nativo) ou tela móvel/toque. */
export function ehModoAppOuCelular(
  win = typeof window !== 'undefined' ? window : null,
  nav = typeof navigator !== 'undefined' ? navigator : null,
) {
  if (nav && nav.standalone === true) return true;
  if (win && (win.Capacitor || win.__TAURI_INTERNALS__)) return true;
  if (win && typeof win.matchMedia === 'function') {
    for (const q of [
      '(display-mode: standalone)',
      '(display-mode: minimal-ui)',
      '(display-mode: fullscreen)',
      '(max-width: 720px)',
      '(pointer: coarse)',
    ]) {
      try {
        if (win.matchMedia(q).matches) return true;
      } catch { /* consulta ignorada */ }
    }
  }
  return false;
}

/**
 * Injeta o item "Recarregar a página" no `#menu-pessoa` (antes de Sair) no modo app instalado / celular,
 * sem alterar `index.html` (0 B na Faixa 1). Idempotente.
 */
export function injetarRecarregarMenuPessoa({
  doc = typeof document !== 'undefined' ? document : null,
  win = typeof window !== 'undefined' ? window : null,
  nav = typeof navigator !== 'undefined' ? navigator : null,
  forcar = false,
} = {}) {
  if (!doc || typeof doc.getElementById !== 'function') return null;
  const menu = doc.getElementById('menu-pessoa');
  if (!menu) return null;
  const deveMostrar = forcar || ehModoAppOuCelular(win, nav);
  const existente = doc.getElementById('bt-recarregar-menu');
  if (!deveMostrar) {
    if (existente) existente.remove();
    return null;
  }
  garantirCssN3a(doc);
  if (existente) return existente;
  const bt = botao('Recarregar a página', {
    id: 'bt-recarregar-menu',
    classe: 'fantasma n3a-menu-recarregar',
    role: 'menuitem',
    'data-acao': 'menu-recarregar',
  }, () => {
    menu.hidden = true;
    const btPessoa = doc.getElementById('bt-pessoa');
    if (btPessoa) btPessoa.setAttribute('aria-expanded', 'false');
    pedirAtualizacaoSwERecarregar();
  });
  const sair = doc.getElementById('bt-sair');
  const conta = doc.getElementById('bt-conta-menu');
  if (sair && sair.parentNode === menu && typeof sair.before === 'function') {
    sair.before(bt);
  } else if (sair && sair.parentNode === menu && typeof menu.insertBefore === 'function') {
    menu.insertBefore(bt, sair);
  } else if (conta && conta.parentNode === menu && typeof conta.after === 'function') {
    conta.after(bt);
  } else {
    menu.append(bt);
  }
  return bt;
}

function iniciarMelhoriasVisuais() {
  if (melhoriasLigadas || typeof document === 'undefined' || !document.getElementById('casca')) return;
  melhoriasLigadas = true;
  carregarCss('css-lazy-motion', 'motion.css');
  carregarCss('css-lazy-menu-ctx', 'menuContexto.css');
  carregarCss('css-lazy-divisor-chat', 'divisor-chat.css');
  injetarRecarregarMenuPessoa();
  if (!observadoresAppLigados && typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    observadoresAppLigados = true;
    for (const q of [
      '(display-mode: standalone)',
      '(display-mode: minimal-ui)',
      '(display-mode: fullscreen)',
      '(max-width: 720px)',
      '(pointer: coarse)',
    ]) {
      try {
        const mq = window.matchMedia(q);
        if (mq && typeof mq.addEventListener === 'function') mq.addEventListener('change', () => injetarRecarregarMenuPessoa());
      } catch { /* sem suporte */ }
    }
  }
  import('./n3a-texto-chat.js').then((m) => m.iniciarTextoChat(), () => {});
  import('./config.js').then((m) => m.aplicarPadraoEmpresaSeSemPreferencia(), () => {});
  import('./n3a-lembrete.js').then((m) => m.ligarCasca(), () => {});
  import('./n3a-caixa.js').then((m) => m.envolverCaixa(), () => {});
  import('./mesa-chefe.js').then((m) => m.ligarMesaChefe(), () => {});
  import('./topo-mais.js').then((m) => m.ligarTopoMais(), () => {});
}

export async function iniciarPwa() {
  iniciarMelhoriasVisuais();
  if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return null;
  if (typeof location !== 'undefined' && location.protocol !== 'https:' && !/^(localhost|127\.0\.0\.1)$/.test(location.hostname)) return null;
  const url = urlDoSw(versaoAtivos());
  if (!url) return null;
  try {
    // updateViaCache 'none': o ativo vem com Cache-Control immutable; a checagem de update vai à rede
    return await navigator.serviceWorker.register(url, { scope: '/', updateViaCache: 'none' });
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Web Push (M1-WIRE-2a, CM-25.1/CM-26): GET /push/vapid (ligado:false → não oferece),
// POST /push/inscricoes { canal: "web_push", destino } → 201 { inscricao_id }, DELETE /push/inscricoes/{id},
// GET/PUT /push/preferencias. O id da inscrição fica só no IndexedDB deste aparelho (apagado no sair).
// ---------------------------------------------------------------------------
function base64UrlParaBytes(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function pushDisponivel() {
  return typeof navigator !== 'undefined' && 'serviceWorker' in navigator && typeof window !== 'undefined' && 'PushManager' in window && typeof Notification !== 'undefined';
}

/** { ligado, chave }: sem chave VAPID no cofre (ligado:false) ou rota ausente, a tela não oferece push. */
export async function estadoPush() {
  try {
    const { dados } = await chamar('/api/v1/push/vapid');
    const chave = typeof dados.chave_publica === 'string' && dados.chave_publica ? dados.chave_publica : null;
    return { ligado: dados.ligado === true && !!chave, chave };
  } catch (e) {
    if (e instanceof ErroApi && e.status === 401) throw e;
    return { ligado: false, chave: null };
  }
}

/** Pede permissão, assina e registra no servidor. Devolve o inscricao_id. */
export async function assinarPush(vapid) {
  if (!pushDisponivel()) throw new Error('Este navegador não recebe avisos no aparelho.');
  const v = vapid || (await estadoPush());
  if (!v.ligado) throw new Error('Os avisos no aparelho não estão ligados neste servidor.');
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') throw new Error('Os avisos do aparelho não foram liberados.');
  const reg = (await navigator.serviceWorker.getRegistration('/')) || (await iniciarPwa());
  if (!reg) throw new Error('O app ainda não terminou de instalar; tente de novo em instantes.');
  const insc = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: base64UrlParaBytes(v.chave) });
  const j = insc.toJSON();
  const destino = { endpoint: j.endpoint, keys: { p256dh: j.keys && j.keys.p256dh, auth: j.keys && j.keys.auth } };
  let r;
  try {
    r = await chamar('/api/v1/push/inscricoes', { metodo: 'POST', corpo: { canal: 'web_push', destino }, chave: novaChave() });
  } catch (e) {
    await insc.unsubscribe().catch(() => {});
    throw e;
  }
  const id = typeof r.dados.inscricao_id === 'string' ? r.dados.inscricao_id : null;
  if (id) {
    inscricaoAtual = id;
    await armazemPush.gravar({ id: 'atual', inscricao_id: id, endpoint: j.endpoint }).catch(() => {});
  }
  return id;
}

export async function cancelarPush() {
  const guardada = await armazemPush.ler().catch(() => null);
  inscricaoAtual = null;
  if (guardada && typeof guardada.inscricao_id === 'string') {
    try {
      await chamar(`/api/v1/push/inscricoes/${enc(guardada.inscricao_id)}`, { metodo: 'DELETE', chave: novaChave() });
    } catch (e) {
      // 404 push.inscricao_nao_encontrada: já não existe; outro erro sobe e a assinatura fica
      if (!(e instanceof ErroApi && e.status === 404)) throw e;
    }
    await armazemPush.apagar().catch(() => {});
  }
  if (!pushDisponivel()) return;
  const reg = await navigator.serviceWorker.getRegistration('/');
  const insc = reg && (await reg.pushManager.getSubscription());
  if (insc) await insc.unsubscribe().catch(() => {});
}

export async function pushAtivo() {
  if (!pushDisponivel()) return false;
  const reg = await navigator.serviceWorker.getRegistration('/');
  return !!(reg && (await reg.pushManager.getSubscription()));
}

/** Lista fechada do servidor (m1_push): UTC, fusos do Brasil e ±HH:MM. */
export const FUSOS = [
  'America/Sao_Paulo', 'America/Noronha', 'America/Bahia', 'America/Fortaleza', 'America/Recife', 'America/Belem',
  'America/Maceio', 'America/Araguaina', 'America/Santarem', 'America/Manaus', 'America/Cuiaba', 'America/Campo_Grande',
  'America/Porto_Velho', 'America/Boa_Vista', 'America/Rio_Branco', 'America/Eirunepe', 'UTC',
];
const RE_FIXO = /^[+-](0\d|1[0-4]):[0-5]\d$/;
export const fusoValido = (f) => typeof f === 'string' && (FUSOS.includes(f) || RE_FIXO.test(f));

/** Fuso deste aparelho, se o servidor aceita; senão o deslocamento fixo de agora. */
export function fusoDoAparelho(data = new Date()) {
  try {
    const f = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (FUSOS.includes(f)) return f;
  } catch {
    // sem Intl: cai no deslocamento
  }
  const off = -data.getTimezoneOffset();
  if (off === 0) return 'UTC';
  const a = Math.abs(off);
  return `${off < 0 ? '-' : '+'}${String(Math.floor(a / 60)).padStart(2, '0')}:${String(a % 60).padStart(2, '0')}`;
}

const minuto = (v) => (Number.isInteger(v) && v >= 0 && v <= 1439 ? v : null);
/** Normaliza a resposta (GET/PUT) e completa o padrão do servidor: tudo ligado, sem silêncio. */
export function normalizarPreferencias(d = {}) {
  return {
    duvida: d.duvida !== false,
    permissao: d.permissao !== false,
    aviso: d.aviso !== false,
    entrega: d.entrega !== false,
    silencio_inicio_min: minuto(d.silencio_inicio_min),
    silencio_fim_min: minuto(d.silencio_fim_min),
    fuso_iana: fusoValido(d.fuso_iana) ? d.fuso_iana : fusoDoAparelho(),
  };
}

/** Corpo exato do PUT (sem `ok`, sem campo a mais). Lança Error com a mensagem para a tela. */
export function corpoPreferencias(p) {
  const ini = p.silencio_inicio_min;
  const fim = p.silencio_fim_min;
  if ((ini === null) !== (fim === null)) throw new Error('Preencha o começo e o fim do silêncio, ou deixe os dois vazios.');
  if (ini !== null && (minuto(ini) === null || minuto(fim) === null || ini === fim)) throw new Error('O silêncio precisa de começo e fim diferentes.');
  if (!fusoValido(p.fuso_iana)) throw new Error('Fuso fora da lista aceita (fusos do Brasil, UTC ou ±HH:MM).');
  return {
    duvida: p.duvida === true,
    permissao: p.permissao === true,
    aviso: p.aviso === true,
    entrega: p.entrega === true,
    silencio_inicio_min: ini,
    silencio_fim_min: fim,
    fuso_iana: p.fuso_iana,
  };
}

export async function lerPreferencias() {
  const { dados } = await chamar('/api/v1/push/preferencias');
  return normalizarPreferencias(dados);
}

export async function gravarPreferencias(p) {
  const { dados } = await chamar('/api/v1/push/preferencias', { metodo: 'PUT', corpo: corpoPreferencias(p), chave: novaChave() });
  return normalizarPreferencias(dados);
}

// ---------------------------------------------------------------------------
// Rascunho do Share Target (gravado pelo service worker)
// ---------------------------------------------------------------------------
function abrirBanco() {
  return new Promise((ok, falha) => {
    if (typeof indexedDB === 'undefined') return falha(new Error('sem IndexedDB'));
    const r = indexedDB.open(BANCO, 3);
    r.onupgradeneeded = () => {
      const db = r.result;
      if (!db.objectStoreNames.contains('ditado')) db.createObjectStore('ditado', { keyPath: ['gravacao', 'seq'] });
      if (!db.objectStoreNames.contains('compartilhado')) db.createObjectStore('compartilhado', { keyPath: 'id' });
      if (!db.objectStoreNames.contains('push')) db.createObjectStore('push', { keyPath: 'id' });
    };
    r.onsuccess = () => ok(r.result);
    r.onerror = () => falha(r.error);
  });
}

async function naLoja(loja, modo, fn) {
  const db = await abrirBanco();
  try {
    return await new Promise((ok, falha) => {
      const tx = db.transaction(loja, modo);
      let r;
      const req = fn(tx.objectStore(loja));
      if (req) req.onsuccess = () => { r = req.result; };
      tx.oncomplete = () => ok(r);
      tx.onerror = () => falha(tx.error);
    });
  } finally {
    db.close();
  }
}
const lerLocal = (loja, id) => naLoja(loja, 'readonly', (l) => l.get(id));
const gravarLocal = (loja, v) => naLoja(loja, 'readwrite', (l) => { l.put(v); });
const apagarLocal = (loja, id) => naLoja(loja, 'readwrite', (l) => { l.delete(id); });
// id da inscrição em memória: o estado-limpo do sair precisa dele já, antes de qualquer await
let inscricaoAtual = null;
/** Para os testes: o id que o sair apagaria agora. */
export const inscricaoEmMemoria = () => inscricaoAtual;

/** Onde fica o inscricao_id deste aparelho (IndexedDB; os testes trocam). */
export const armazemPush = {
  ler: () => lerLocal('push', 'atual'),
  gravar: (v) => gravarLocal('push', v),
  apagar: () => apagarLocal('push', 'atual'),
};

/** Lê e apaga (na mesma transação) o rascunho compartilhado. Vencido (> 10 min) é descartado. */
export async function tirarCompartilhado(agora = Date.now()) {
  const db = await abrirBanco();
  try {
    return await new Promise((ok, falha) => {
      const tx = db.transaction('compartilhado', 'readwrite');
      const loja = tx.objectStore('compartilhado');
      const g = loja.get('atual');
      let achado = null;
      g.onsuccess = () => {
        achado = g.result || null;
        loja.delete('atual');
      };
      tx.oncomplete = () => ok(achado && agora - Number(achado.em || 0) <= 10 * 60 * 1000 ? achado : null);
      tx.onerror = () => falha(tx.error);
    });
  } finally {
    db.close();
  }
}

/** Cancela a assinatura deste navegador pela página (sem depender de o service worker controlar a aba). */
export async function cancelarAssinaturaLocal() {
  if (!pushDisponivel()) return false;
  try {
    const reg = await navigator.serviceWorker.getRegistration('/');
    const insc = reg && (await reg.pushManager.getSubscription());
    if (!insc) return false;
    await insc.unsubscribe();
    return true;
  } catch {
    return false;
  }
}

/**
 * Sair: com a sessão ainda válida (o estado-limpo roda antes do POST /sessao-web/sair), apaga a inscrição
 * no servidor pelo id em memória, antes de o banco local sumir. fetch keepalive, sem o tratamento de 401
 * da tela; no caminho do 401 ele só falha calado (a limpeza do lado do servidor é do sair()).
 */
export function apagarInscricaoNoServidor() {
  const id = inscricaoAtual;
  inscricaoAtual = null;
  if (!id || typeof fetch !== 'function') return false;
  fetch(`/api/v1/push/inscricoes/${enc(id)}`, {
    method: 'DELETE',
    headers: cabecalhosAuth({ Accept: 'application/json', 'X-Nucleo-Acao': '1', 'Idempotency-Key': novaChave() }),
    credentials: 'same-origin',
    cache: 'no-store',
    keepalive: true,
  }).catch(() => {});
  return true;
}

/** W-95: sair / 401 apaga o banco local (ditado, compartilhamento, push), a assinatura e o badge. */
export function limparLocal() {
  // a assinatura sai pela página: sem controller (Ctrl+Shift+R, 1ª carga) o service worker nem recebe o "limpar"
  cancelarAssinaturaLocal();
  try {
    if (typeof indexedDB !== 'undefined') indexedDB.deleteDatabase(BANCO);
  } catch {
    // nada a apagar
  }
  try {
    if (typeof navigator !== 'undefined' && typeof navigator.clearAppBadge === 'function') navigator.clearAppBadge().catch(() => {});
  } catch {
    // badge opcional
  }
  if (typeof navigator !== 'undefined' && navigator.serviceWorker && navigator.serviceWorker.controller) {
    navigator.serviceWorker.controller.postMessage({ tipo: 'limpar' });
  }
}

ouvir('estado-limpo', () => {
  apagarInscricaoNoServidor();
  limparLocal();
  esquecerLeituras();
  esconderAvisoVersaoNova();
  marco = '';
});

ouvir('fluxo-aberto', () => {
  verificarVersaoAtual();
});

ouvir('modulo-lazy', (erro) => {
  tratarModuloLazyFalhou({ erro });
});

aoVersaoAtivos((remota) => {
  if (logado()) aplicarVersaoRemota(remota);
});

// ---------------------------------------------------------------------------
// Recuperação (CM-29/CM-30): ao voltar de offline ou de suspensa (aba escondida > 20 s, bfcache),
// um GET /api/v1/sincronizar/delta desde o cursor de quando a tela saiu. Aplica as leituras feitas
// noutro aparelho (leitura.atualizada), guarda as contagens do Por ti e pede ao Por ti que recarregue.
// ---------------------------------------------------------------------------
export const SUSPENSA_MS = 20000;
let marco = '';
let escondidaEm = 0;
let recuperando = null;
let deltaAusente = false;
let aplicandoDelta = false;

// "Marcar como lida" na Caixa (e abrir uma conversa marcada como não lida) vira leitura da sessão
// até o cursor global de agora; a que veio de outro aparelho pelo delta não volta ao servidor.
ouvir('sessao-prefs', (d) => {
  if (aplicandoDelta || !d || d.naoLida !== false || typeof d.sessao !== 'string') return;
  if (estado.eu && estado.eu.tipo_ator && estado.eu.tipo_ator !== 'pessoa') return;
  marcarLeitura('sessao', d.sessao, estado.cursorGlobal).catch(() => {});
});

function guardarMarco() {
  if (!marco && numCursor(estado.cursorGlobal) >= 0) marco = estado.cursorGlobal;
}

/** Aplica o resultado de buscarDelta na tela. Exportada para os testes. */
export function aplicarDelta(d) {
  let mudou = d.modo === 'ressincronizar';
  for (const ev of d.eventos) {
    const env = ev.envelope && typeof ev.envelope === 'object' ? ev.envelope : {};
    const dd = env.dados && typeof env.dados === 'object' ? env.dados : {};
    if (ev.nome === 'leitura.atualizada') {
      if ((dd.recurso_tipo === 'sessao' || dd.recurso_tipo === 'conversa') && typeof dd.recurso_id === 'string') {
        aplicandoDelta = true;
        try {
          marcarSessaoLida(dd.recurso_id, false);
        } finally {
          aplicandoDelta = false;
        }
      }
    }
    mudou = true;
  }
  if (d.contagens) {
    const antes = JSON.stringify(estado.n3aContagens || null);
    estado.n3aContagens = { ...d.contagens };
    if (JSON.stringify(estado.n3aContagens) !== antes) mudou = true;
  }
  if (mudou) emitir('n3a-porti');
  if (d.versao_ativos) aplicarVersaoRemota(d.versao_ativos);
  return mudou;
}

export function recuperar() {
  if (recuperando || deltaAusente || !logado()) return recuperando;
  const desde = marco || estado.cursorGlobal;
  marco = '';
  recuperando = buscarDelta(desde)
    .then(aplicarDelta)
    .catch((e) => {
      if (e instanceof ErroApi && (e.status === 404 || e.status === 501)) deltaAusente = true;
      return false;
    })
    .finally(() => {
      recuperando = null;
    });
  return recuperando;
}

if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
  window.addEventListener('offline', guardarMarco);
  window.addEventListener('online', () => recuperar());
  window.addEventListener('pageshow', (e) => {
    if (e && e.persisted) recuperar();
  });
  window.addEventListener('unhandledrejection', (ev) => {
    if (ehErroImportModulo(ev && ev.reason)) {
      tratarModuloLazyFalhou({ erro: ev.reason, avisarUnico: true });
    }
  });
}
if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') {
      escondidaEm = Date.now();
      guardarMarco();
    } else if (escondidaEm && Date.now() - escondidaEm >= SUSPENSA_MS) {
      escondidaEm = 0;
      recuperar();
    } else {
      escondidaEm = 0;
      marco = '';
    }
  });
}

// carrega o id guardado (assinatura de uma visita anterior) para o sair conseguir apagar
if (typeof indexedDB !== 'undefined') {
  armazemPush.ler().then((v) => {
    if (v && typeof v.inscricao_id === 'string' && !inscricaoAtual) inscricaoAtual = v.inscricao_id;
  }).catch(() => {});
}
