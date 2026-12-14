// Service Worker do Orquestrador (N3-A · W-100, W-101; CADERNO-TELA-N3c + EM-N3c). Fonte: ativos/js/lazy/n3a-sw.js
// (fora do pacote inicial). Registrado no caminho versionado «ativos»/<versão>/js/lazy/n3a-sw.js com escopo "/":
// o servidor (web.rs, CAMINHO_SERVICE_WORKER) manda Service-Worker-Allowed: / só neste ativo.
// Versão nova dos ativos = URL nova: o registro troca de script, o novo assume (skipWaiting + claim)
// e o activate apaga os caches orq-* das versões anteriores.
// Regra rígida de cache: só ativos estáticos versionados da casca («ativos»/<versao>/*),
// a página offline e o manifesto. Nunca /api/*, fluxos SSE, downloads, anexos, prévias,
// Drive, Pastas ou Wiki. Sem eval, sem CDN, sem importScripts de fora.
'use strict';

const VERSAO = (() => {
  try {
    // segmento de versão como o servidor serve: <hex> (Rust, web.rs) ou v<hex> (simulado antigo)
    const m = /^\/ativos\/(v?[0-9a-f]{6,64})\/js\/lazy\/n3a-sw\.js$/.exec(new URL(self.location.href).pathname);
    return m ? m[1] : 'sem-versao';
  } catch {
    return 'sem-versao';
  }
})();
const CACHE = `orq-casca-${VERSAO}`;
const BASE = VERSAO === 'sem-versao' ? '/ativos' : `/ativos/${VERSAO}`;
const RE_VERSIONADO = /^\/ativos\/v?[0-9a-f]{6,64}\//;
const PRE = [
  `${BASE}/app.css`,
  `${BASE}/css/lazy/n3a.css`,
  `${BASE}/css/lazy/config.css`,
  `${BASE}/js/lazy/n3a-offline.js`,
  `${BASE}/icone.svg`,
  '/manifest.webmanifest',
];
const BANCO = 'nucleo-n3a';
// Nome do produto (cópia de PRODUTO em util.js: o service worker não importa módulo; a suíte confere).
const PRODUTO = 'CorpPane';
const MAX_ARQUIVOS = 10;
const MAX_ARQUIVO = 100 * 1024 * 1024;
const MAX_TEXTO = 200000;
// Espelho exato de CSP_WEB (crates/servico/src/web.rs); a suíte confere.
const CSP_OFFLINE = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; frame-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types nucleo";

/**
 * Só cacheia ativo estático (nunca API, fluxo, download nem conteúdo privado): sem query,
 * sem Range nem Authorization, e só a versão deste SW («ativos»/<VERSAO>/) ou o manifesto.
 */
function cacheavel(url, req) {
  if (url.origin !== self.location.origin) return false;
  const p = url.pathname;
  if (p.startsWith('/api/') || p.startsWith('/_') || p.includes('/fluxo')) return false;
  if (url.search) return false;
  const h = req && req.headers;
  if (h && typeof h.has === 'function' && (h.has('range') || h.has('authorization'))) return false;
  return (VERSAO !== 'sem-versao' && p.startsWith(`${BASE}/`)) || p === '/manifest.webmanifest';
}

/** Ativo versionado só entra no cache com resposta 200 imutável (o modo --pasta-ativos manda no-cache). */
function imutavel(resp) {
  if (!resp || resp.status !== 200 || resp.type !== 'basic') return false;
  const cc = (resp.headers.get('cache-control') || '').toLowerCase();
  return cc.includes('immutable') && !/no-store|private/.test(cc);
}

self.addEventListener('install', (ev) => {
  ev.waitUntil((async () => {
    const c = await caches.open(CACHE);
    // O manifesto (no-cache) entra para a tela instalada abrir offline; ativo versionado só se imutável.
    await Promise.all(PRE.map(async (u) => {
      try {
        const resp = await fetch(new Request(u, { cache: 'reload', credentials: 'same-origin' }));
        if (u === '/manifest.webmanifest' ? (resp.ok && resp.status === 200) : (VERSAO !== 'sem-versao' && imutavel(resp))) await c.put(u, resp);
      } catch {
        // o que faltar entra no 1º uso
      }
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (ev) => {
  ev.waitUntil((async () => {
    for (const k of await caches.keys()) if (k.startsWith('orq-') && k !== CACHE) await caches.delete(k);
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', (ev) => {
  const req = ev.request;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (req.method === 'POST' && url.pathname === '/compartilhar/receber') {
    ev.respondWith(receberCompartilhado(req));
    return;
  }
  if (req.method !== 'GET') return;
  if (url.pathname === '/offline.html') {
    ev.respondWith(paginaOffline('/caixa'));
    return;
  }
  if (req.mode === 'navigate') {
    // navegação: sempre a rede (index.html é no-cache); sem rede, a página offline
    ev.respondWith(fetch(req).catch(() => paginaOffline(url.pathname + url.search)));
    return;
  }
  if (!cacheavel(url, req)) return; // API, SSE, downloads, Range, outra versão: direto na rede
  const versionado = RE_VERSIONADO.test(url.pathname);
  ev.respondWith((async () => {
    const c = await caches.open(CACHE);
    const achado = await c.match(req);
    if (achado && versionado) return achado;
    try {
      const resp = await fetch(req);
      if (versionado && imutavel(resp)) c.put(req, resp.clone()).catch(() => {});
      return resp;
    } catch (e) {
      if (achado) return achado;
      throw e;
    }
  })());
});

/** Caminho interno seguro (sem open redirect): /algo, nunca //host nem /\host. */
function caminhoInterno(bruto, padrao) {
  if (typeof bruto !== 'string' || !bruto.startsWith('/') || bruto.startsWith('//') || bruto.startsWith('/\\') || /[\u0000-\u001f]/.test(bruto)) return padrao;
  try {
    const u = new URL(bruto, self.location.origin);
    return u.origin === self.location.origin ? u.pathname + u.search + u.hash : padrao;
  } catch {
    return padrao;
  }
}

function paginaOffline(de) {
  const volta = encodeURIComponent(caminhoInterno(de, '/caixa'));
  const html = '<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">'
    + `<title>Sem conexão · ${PRODUTO}</title>`
    + `<link rel="stylesheet" href="${BASE}/app.css"><link rel="stylesheet" href="${BASE}/css/lazy/n3a.css">`
    // Aparência (padrão Grade): o n3a-offline.js copia tema e `portal.aparencia` para o <html>.
    + `<link rel="stylesheet" href="${BASE}/css/lazy/config.css">`
    + `<script type="module" src="${BASE}/js/lazy/n3a-offline.js"></script></head>`
    + `<body class="n3a-offline-corpo"><main class="n3a-offline cartao" data-volta="${volta}" aria-labelledby="off-tit">`
    + `<h1 id="off-tit">Sem conexão com o ${PRODUTO}</h1>`
    + '<p>Assim que a rede voltar, a tela que você abriu volta sozinha. Nada do que estava nas conversas fica guardado neste aparelho.</p>'
    + '<p class="apoio" id="off-estado" role="status" aria-live="polite">Tentando de novo a cada 15 segundos.</p>'
    + '<button type="button" class="botao primario" id="off-tentar">Tentar agora</button>'
    + '</main></body></html>';
  return new Response(html, {
    status: 503,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': CSP_OFFLINE,
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Referrer-Policy': 'same-origin',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

// ---------------------------------------------------------------------------
// Share Target (W-101): o POST do sistema é cross-site e não leva o cookie
// SameSite=Strict; o SW guarda o rascunho no IndexedDB e manda para /caixa?compartilhado=1.
// Nada é enviado ao servidor aqui.
// ---------------------------------------------------------------------------
function abrirBanco() {
  return new Promise((ok, falha) => {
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

async function receberCompartilhado(req) {
  const voltar = (q) => new Response(null, { status: 303, headers: { Location: `/caixa?compartilhado=${q}`, 'Cache-Control': 'no-store' } });
  let form;
  try {
    form = await req.formData();
  } catch {
    return voltar('erro');
  }
  const corta = (v) => (typeof v === 'string' ? v.slice(0, MAX_TEXTO) : '');
  const arquivos = form.getAll('arquivos').concat(form.getAll('files')).filter((f) => f && typeof f === 'object' && 'size' in f);
  if (arquivos.length > MAX_ARQUIVOS || arquivos.some((f) => f.size > MAX_ARQUIVO)) return voltar('grande');
  const rascunho = { id: 'atual', titulo: corta(form.get('title')), texto: corta(form.get('text')), url: corta(form.get('url')), arquivos, em: Date.now() };
  try {
    const db = await abrirBanco();
    await new Promise((ok, falha) => {
      const tx = db.transaction('compartilhado', 'readwrite');
      tx.objectStore('compartilhado').put(rascunho);
      tx.oncomplete = ok;
      tx.onerror = () => falha(tx.error);
    });
    db.close();
  } catch {
    return voltar('erro');
  }
  return voltar('1');
}

// ---------------------------------------------------------------------------
// Web Push (W-101 + EM-T5): envelope fechado { ref, cat, n }. O texto da
// notificação é neutro e fixo por categoria; nunca segredo nem trecho de arquivo.
// ---------------------------------------------------------------------------
const TITULOS = {
  permissao: 'Um agente pediu permissão',
  duvida: 'Um agente tem uma dúvida',
  aviso: `Novo aviso no ${PRODUTO}`,
  entrega: 'Um envio espera tua confirmação',
  envio: 'Um envio espera tua confirmação',
  conversa: 'Uma conversa terminou',
};
const DESTINOS = { permissao: '/por-ti', duvida: '/por-ti', aviso: '/por-ti', entrega: '/por-ti', envio: '/por-ti', conversa: '/conversas' };

/**
 * cat "leitura" (M1-WIRE-2a, CM-25.3): lido noutro aparelho. Acerta o badge e não mostra nada. O envelope
 * não diz o que foi lido (ref opaca): só com nada pendente (n === 0) as notificações saem; senão ficam.
 */
async function aplicarLeitura(n) {
  if (n !== 0) return;
  try {
    const abertas = await self.registration.getNotifications();
    for (const x of abertas) x.close();
  } catch {
    // sem getNotifications: o badge basta
  }
}

async function badge(n) {
  if (n === null || !self.navigator || typeof self.navigator.setAppBadge !== 'function') return;
  try {
    if (n > 0) await self.navigator.setAppBadge(n);
    else await self.navigator.clearAppBadge();
  } catch {
    // badge é opcional
  }
}

self.addEventListener('push', (ev) => {
  let d = {};
  try {
    d = ev.data ? ev.data.json() : {};
  } catch {
    d = {};
  }
  const n = Number.isInteger(Number(d.n)) && Number(d.n) >= 0 ? Number(d.n) : null;
  if (d.cat === 'leitura') {
    ev.waitUntil(Promise.all([badge(n), aplicarLeitura(n)]));
    return;
  }
  const cat = Object.hasOwn(TITULOS, d.cat) ? d.cat : 'aviso';
  const destino = caminhoInterno(d.url_destino, DESTINOS[cat]);
  ev.waitUntil((async () => {
    await badge(n);
    await self.registration.showNotification(TITULOS[cat], {
      body: 'Toque para abrir.',
      tag: `orq-${cat}`,
      icon: `${BASE}/icone.svg`,
      data: { url: destino, ref: typeof d.ref === 'string' ? d.ref.slice(0, 128) : '' },
    });
  })());
});

self.addEventListener('notificationclick', (ev) => {
  ev.notification.close();
  const alvo = caminhoInterno(ev.notification.data && ev.notification.data.url, '/por-ti');
  ev.waitUntil((async () => {
    const janelas = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const j of janelas) {
      if (new URL(j.url).origin !== self.location.origin || !('focus' in j)) continue;
      try {
        // navigate() rejeita em janela que este SW não controla: aí cai no openWindow
        const nav = 'navigate' in j ? await j.navigate(alvo) : null;
        if (nav) return nav.focus ? nav.focus() : nav;
      } catch {
        // janela não controlada: segue para a próxima ou abre uma nova
      }
    }
    return self.clients.openWindow(alvo);
  })());
});

self.addEventListener('message', (ev) => {
  if (!ev.data || ev.source && new URL(ev.source.url).origin !== self.location.origin) return;
  if (ev.data.tipo === 'limpar') {
    // sair / 401: este aparelho para de receber push (o servidor apaga a inscrição no 410 seguinte)
    ev.waitUntil(Promise.all([
      new Promise((ok) => {
        const r = indexedDB.deleteDatabase(BANCO);
        r.onsuccess = r.onerror = r.onblocked = () => ok();
      }),
      self.registration.pushManager.getSubscription().then((s) => s && s.unsubscribe()).catch(() => null),
    ]));
  }
});
