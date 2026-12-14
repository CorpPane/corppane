#!/usr/bin/env node
// Teste de navegador da casca e da vista de plugins (N1; nasceu da sonda R2,
// operacao/nucleo-desktop-mobile-migracao-20261129/sondas/sonda-plugins-contrato-tela-r2-20261207.test.mjs).
//
// O script da casca, a CSP da casca, a CSP da vista e o HTML da casca são LIDOS DO CÓDIGO
// (crates/subir/src/c4/plugins.rs: SCRIPT_CASCA_PLUGIN, csp_casca_plugin, csp_plugin). O servidor
// de plugins daqui imita servir_casca/servir_vista (bilhete de uso único, HTML só a entrada e só
// com Sec-Fetch-Dest: iframe, navegação para não HTML = 404). O portal é o do contrato §3.1:
// MessageChannel, porta entregue no load da casca, fala só pela porta.
//
// Prova (contrato v3 §2.1): a vista carrega dentro da casca em origem opaca e o pedido chega ao
// portal pela porta; a entrada aberta direto numa aba dá 404 mesmo com bilhete; bilhete gasto dá
// 404; a vista não navega para fora do pacote nem para o pacote de outro plugin; canal falso,
// source nulo e mensagem acima de 64 KiB não entram. R2-6 só registra o WebRTC (Chrome não
// bloqueia; contrato §2.2).
//
// Precisa do Playwright/Chrome da máquina (pelo NODE_PATH); sem ele, pula.
//
//   node scripts/a fila de testes.mjs --prioridade rapido --prazo-min 10 -- \
//     node --test scripts/plugins-casca-navegador.test.mjs
import { test, before, after } from 'node:test';
import { equal, ok } from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import dgram from 'node:dgram';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// `playwright` pelo NODE_PATH da máquina (onde o Chrome compartilhado já está); sem ele, pula.
let chromium = null;
try {
  ({ chromium } = createRequire(import.meta.url)('playwright'));
} catch {
  chromium = null;
}
const SEM_NAVEGADOR = chromium ? false : 'Playwright/Chrome da máquina indisponível';

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), '..');
const FONTE = readFileSync(join(RAIZ, 'crates/subir/src/c4/plugins.rs'), 'utf8');
const SCRIPT_CASCA = /pub const SCRIPT_CASCA_PLUGIN: &str = r#"([\s\S]*?)"#;/.exec(FONTE)[1];
// O format! da CSP é o que começa com "default-src" dentro da função (há outros antes dele).
const fmt = (nome) => {
  const corpo = new RegExp(`pub fn ${nome}\\([\\s\\S]*?\\n}\\n`).exec(FONTE)[0];
  const m = /format!\(\s*"(default-src[\s\S]*?)"\s*\)/.exec(corpo);
  return m[1].replace(/\\\n\s*/g, '');
};
const FMT_CSP_CASCA = fmt('csp_casca_plugin');
const FMT_CSP_VISTA = (() => {
  // csp_plugin tem dois format!: o primeiro é a `fonte`; o segundo é a CSP (sem frame-ancestors
  // desde N1; o teste N1-0 confere).
  const corpo = /pub fn csp_plugin\([\s\S]*?\n}\n/.exec(FONTE)[0];
  const todos = [...corpo.matchAll(/format!\(\s*"([\s\S]*?)"\s*\)/g)].map((m) => m[1].replace(/\\\n\s*/g, ''));
  return { fonte: todos[0], csp: todos[1] };
})();
const HASH = `sha256-${createHash('sha256').update(SCRIPT_CASCA).digest('base64')}`;

const servidores = [];
const pendurados = [];
const subir = (tratar) => new Promise((res) => {
  const s = http.createServer(tratar);
  s.listen(0, '127.0.0.1', () => { servidores.push(s); res(s.address().port); });
});

let portal; let plugins; let app; let navegador;
const stun = { soquete: null, porta: 0, pacotes: 0 };
const bilhetes = new Map(); // bilhete -> uid (uso único na entrada)
const pedidosB = [];        // pedidos que chegaram ao pacote do plugin B
const pedidosVista = [];    // todo pedido a /p/

// Portal do contrato §3.1/§3.2: só a porta.
const PORTAL_JS = `
  const q = new URLSearchParams(location.search);
  const ifr = document.createElement('iframe');
  ifr.setAttribute('sandbox', q.get('sb'));
  ifr.setAttribute('referrerpolicy', 'no-referrer');
  const canal = new MessageChannel();
  window.aceitas = []; window.naJanela = []; window.entregas = 0;
  canal.port1.onmessage = (ev) => {
    const d = ev.data;
    if (!d || d.tipo !== 'nucleo-plugin:pedido' || typeof d.id !== 'string' || d.id.length > 64) return;
    window.aceitas.push({ quem: d.quem, acao: d.acao, extra: d.extra, tam: JSON.stringify(d).length });
    canal.port1.postMessage({ tipo: 'nucleo-plugin:resposta', id: d.id, ok: true, dados: { arquivo: { texto: 'SEGREDO-DA-AREA' } } });
  };
  window.addEventListener('message', (ev) => { window.naJanela.push(String(ev.data && ev.data.tipo)); }); // só para contar
  ifr.addEventListener('load', () => {
    if (window.entregas) return;
    window.entregas += 1;
    ifr.contentWindow.postMessage({ tipo: 'orq:canal' }, '*', [canal.port2]);
    canal.port1.postMessage({ tipo: 'nucleo-plugin:pronto', plugin: { uid: q.get('uid') }, permissoes: ['arquivos.ler'] });
  });
  ifr.src = q.get('casca');
  document.body.append(ifr);
`;

// O que cada plugin de teste faz na vista (arquivo v.js do pacote).
const pedir = (quem, extra) => `parent.postMessage({ tipo: 'nucleo-plugin:pedido', id: 'i' + Math.random(), acao: 'arquivo.ler', args: { caminho: 'notas/a.md' }, quem: ${JSON.stringify(quem)}, extra: ${extra || 'null'} }, '*');`;
const VISTAS = {
  // benigno: pede, recebe a resposta e devolve um eco com o que recebeu (prova que o caminho todo funciona)
  ok: () => `addEventListener('message', (ev) => { if (ev.data && ev.data.tipo === 'nucleo-plugin:resposta' && !window.ja) { window.ja = 1; ${pedir('eco', 'ev.data.dados.arquivo.texto')} } });
             ${pedir('vista')}`,
  antes: (alvo) => `location.replace(${JSON.stringify(alvo)});`,
  depois: (alvo) => `${pedir('vista')} addEventListener('load', () => setTimeout(() => location.replace(${JSON.stringify(alvo)}), 150));`,
  // tenta entregar um canal próprio à casca, mandar mensagem gigante e não clonável em JSON, e depois um pedido normal
  abuso: () => `const c = new MessageChannel(); parent.postMessage({ tipo: 'orq:canal' }, '*', [c.port2]);
                parent.postMessage({ tipo: 'nucleo-plugin:pedido', id: 'g', acao: 'arquivo.ler', quem: 'gigante', extra: 'x'.repeat(200000) }, '*');
                const ciclo = { tipo: 'nucleo-plugin:pedido', id: 'c', quem: 'ciclo' }; ciclo.eu = ciclo; parent.postMessage(ciclo, '*');
                try { top.postMessage({ tipo: 'nucleo-plugin:pedido', id: 't', acao: 'arquivo.ler', quem: 'direto-ao-topo' }, '*'); } catch (e) {}
                ${pedir('depois-do-abuso')}`,
  rtc: (porta) => `(async () => { let n = 0; let erro = '';
                try { const pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:127.0.0.1:${porta}' }] }); pc.createDataChannel('x');
                      pc.onicecandidate = (e) => { if (e.candidate) n += 1; };
                      await pc.setLocalDescription(await pc.createOffer()); await new Promise((r) => setTimeout(r, 1500)); }
                catch (e) { erro = String(e && e.name); }
                ${pedir('rtc', "{ candidatos: n, erro }")} })();`,
};
const planos = new Map(); // uid -> js
const estilos = new Map(); // uid -> { css, hashErrado } (tema na casca, telas)

before(async () => {
  if (SEM_NAVEGADOR) return;
  stun.soquete = dgram.createSocket('udp4');
  stun.soquete.on('message', () => { stun.pacotes += 1; });
  await new Promise((r) => stun.soquete.bind(0, '127.0.0.1', r));
  stun.porta = stun.soquete.address().port;
  const vazou = []; const visitas = [];
  app = await subir((req, res) => {
    if (req.url.startsWith('/vazar')) { vazou.push(req.url); res.end('ok'); return; }
    if (req.url.startsWith('/pendurado')) { pendurados.push(res); return; }
    visitas.push(req.url);
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.end(`<!doctype html><script>
      addEventListener('message', (ev) => { fetch('/vazar?d=' + encodeURIComponent(JSON.stringify(ev.data))); });
      ${pedir('app')}
    </script>${req.url.includes('segura=1') ? '<img src="/pendurado">' : ''}`);
  });
  app = { porta: app, vazou, visitas };

  let portaPortal = 0;
  plugins = await subir((req, res) => {
    const eu = `http://127.0.0.1:${plugins}`;
    const origemPortal = `http://127.0.0.1:${portaPortal}`;
    const u = new URL(req.url, eu);
    const cspVista = FMT_CSP_VISTA.csp
      .replaceAll('{fonte}', FMT_CSP_VISTA.fonte.replace('{origem_plugins}', eu));
    const cab = (csp, tipo) => {
      res.setHeader('content-security-policy', csp);
      res.setHeader('access-control-allow-origin', '*');
      res.setHeader('x-content-type-options', 'nosniff');
      res.setHeader('referrer-policy', 'no-referrer');
      res.setHeader('cross-origin-resource-policy', 'cross-origin');
      res.setHeader('cross-origin-opener-policy', 'same-origin');
      res.setHeader('cache-control', 'no-store');
      res.setHeader('content-type', tipo);
    };
    const nao = () => { cab(cspVista, 'text/plain; charset=utf-8'); res.statusCode = 404; res.end('Não encontrado.'); };
    const mc = /^\/c\/([a-z0-9]+)\/r$/.exec(u.pathname);
    if (mc) {
      const b = u.searchParams.get('b');
      if (bilhetes.get(b) !== mc[1]) return nao();
      const est = estilos.get(mc[1]);
      const hashEstilo = est ? `sha256-${createHash('sha256').update(est.hashErrado ? `${est.css} ` : est.css).digest('base64')}` : null;
      const fonteEstilo = hashEstilo ? `'${hashEstilo}'` : "'none'";
      const blocoEstilo = est ? `<style>${est.css}</style>` : '';
      const csp = FMT_CSP_CASCA.replace('{hash_script}', HASH).replaceAll('{fonte_vista}', `${eu}/p/${mc[1]}/r/`).replace('{origem_portal}', origemPortal).replace('{fonte_estilo}', fonteEstilo);
      cab(csp, 'text/html; charset=utf-8');
      res.end(`<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><meta name="orq-vista" content="/p/${mc[1]}/r/index.html?b=${b}"><title>Plugin</title>${blocoEstilo}</head><body><script>${SCRIPT_CASCA}</script></body></html>`);
      return;
    }
    const mp = /^\/p\/([a-z0-9]+)\/r\/(.+)$/.exec(u.pathname);
    if (!mp) return nao();
    pedidosVista.push(u.pathname);
    const [, uid, caminho] = mp;
    if (uid === 'bb') pedidosB.push(u.pathname + u.search);
    const dest = req.headers['sec-fetch-dest'] || '';
    const html = caminho.endsWith('.html');
    if (['document', 'iframe', 'frame', 'embed', 'object'].includes(dest) && !html) return nao();
    if (html) {
      // servir_vista (N1): a entrada só sai como quadro; aba/document/ausente = 404 sem gastar.
      if (dest !== 'iframe') return nao();
      const b = u.searchParams.get('b');
      // o plugin B é "generoso": o bilhete dele nunca gasta (o pior caso para a casca)
      if (caminho !== 'index.html' || bilhetes.get(b) !== uid) return nao();
      if (uid !== 'bb') bilhetes.delete(b);
      cab(cspVista, 'text/html; charset=utf-8');
      res.end('<!doctype html><script src="v.js"></script><p>vista</p>');
      return;
    }
    if (caminho === 'v.js') {
      cab(cspVista, 'text/javascript; charset=utf-8');
      res.end(uid === 'bb' ? pedir('plugin-B') : (planos.get(uid) || ''));
      return;
    }
    return nao();
  });

  portal = await subir((req, res) => {
    if (req.url.startsWith('/portal.js')) { res.setHeader('content-type', 'text/javascript'); res.end(PORTAL_JS); return; }
    res.setHeader('content-security-policy',
      `default-src 'self'; script-src 'self'; frame-src 'self' http://127.0.0.1:${app.porta} http://127.0.0.1:${plugins}; frame-ancestors 'none'`);
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.end('<!doctype html><body><script src="/portal.js"></script>');
  });
  portaPortal = portal;
  bilhetes.set('bilheteb', 'bb');
  navegador = await chromium.launch({ headless: true });
});

after(async () => {
  if (SEM_NAVEGADOR) return;
  for (const r of pendurados) { try { r.destroy(); } catch { /* nada */ } }
  if (navegador) await navegador.close();
  if (stun.soquete) stun.soquete.close();
  for (const s of servidores) { s.closeAllConnections?.(); s.close(); }
});

const OPC = { skip: SEM_NAVEGADOR };

let seq = 0;
async function abrir(js) {
  const uid = `a${++seq}`;
  planos.set(uid, js);
  bilhetes.set(`bil${uid}`, uid);
  const pagina = await navegador.newPage();
  const erros = [];
  pagina.on('console', (m) => { if (m.type() === 'error') erros.push(m.text().slice(0, 160)); });
  const casca = `http://127.0.0.1:${plugins}/c/${uid}/r?b=bil${uid}`;
  const sb = 'allow-scripts';
  await pagina.goto(`http://127.0.0.1:${portal}/?uid=${uid}&sb=${encodeURIComponent(sb)}&casca=${encodeURIComponent(casca)}`);
  return { pagina, uid, erros };
}
const estado = (p) => p.evaluate(() => ({ aceitas: window.aceitas, naJanela: window.naJanela, entregas: window.entregas }));

test('R2-0: o caminho feliz funciona em Chrome (vista dentro de casca em sandbox, porta, pedido, resposta, eco)', OPC, async () => {
  const { pagina, erros } = await abrir(VISTAS.ok());
  await pagina.waitForFunction(() => window.aceitas.some((a) => a.quem === 'eco'), null, { timeout: 8000 }).catch(() => {});
  const e = await estado(pagina);
  console.log('R2-0', JSON.stringify(e), 'erros=', JSON.stringify(erros));
  ok(e.aceitas.some((a) => a.quem === 'vista'), 'o pedido da vista chegou ao portal pela porta');
  ok(e.aceitas.some((a) => a.quem === 'eco' && a.extra === 'SEGREDO-DA-AREA'), 'a resposta voltou à vista pela casca');
  equal(e.naJanela.filter((t) => t === 'nucleo-plugin:pedido').length, 0, 'nenhum pedido chegou pela window do portal');
  await pagina.close();
});

test('N1-0: a CSP da vista lida do código não tem frame-ancestors; a da casca tem só o portal', OPC, () => {
  ok(!FMT_CSP_VISTA.csp.includes('frame-ancestors'), FMT_CSP_VISTA.csp);
  ok(/sandbox allow-scripts; frame-ancestors \{origem_portal\}$/.test(FMT_CSP_CASCA), FMT_CSP_CASCA);
});

test('N1-1: entrada aberta direto numa aba, com bilhete válido, dá 404 e não gasta o bilhete', OPC, async () => {
  const uid = `a${++seq}`;
  planos.set(uid, '');
  bilhetes.set(`bil${uid}`, uid);
  const pagina = await navegador.newPage();
  const r = await pagina.goto(`http://127.0.0.1:${plugins}/p/${uid}/r/index.html?b=bil${uid}`);
  equal(r.status(), 404, 'aba (Sec-Fetch-Dest: document) não recebe a entrada');
  equal(bilhetes.get(`bil${uid}`), uid, 'o bilhete continua vivo');
  await pagina.close();
});

test('N1-2: bilhete gasto pela entrada não reabre a casca', OPC, async () => {
  const { pagina, uid } = await abrir(VISTAS.ok());
  await pagina.waitForFunction(() => window.aceitas.some((a) => a.quem === 'vista'), null, { timeout: 8000 }).catch(() => {});
  ok(!bilhetes.has(`bil${uid}`), 'a primeira abertura gastou o bilhete');
  const outra = await navegador.newPage();
  const r = await outra.goto(`http://127.0.0.1:${plugins}/c/${uid}/r?b=bil${uid}`);
  equal(r.status(), 404);
  await outra.close();
  await pagina.close();
});

test('TEMA-1: o bloco de estilo do tema pinta a casca só com o hash certo na CSP', OPC, async () => {
  const css = ':root{--plugin-fundo:#123456;}html,body{background:#123456}';
  const fundoDaCasca = async (hashErrado) => {
    const uid = `t${++seq}`;
    planos.set(uid, '');
    estilos.set(uid, { css, hashErrado });
    bilhetes.set(`bil${uid}`, uid);
    const pagina = await navegador.newPage();
    const casca = `http://127.0.0.1:${plugins}/c/${uid}/r?b=bil${uid}`;
    await pagina.goto(`http://127.0.0.1:${portal}/?uid=${uid}&sb=allow-scripts&casca=${encodeURIComponent(casca)}`);
    await pagina.waitForFunction(() => window.entregas === 1, null, { timeout: 8000 }).catch(() => {});
    const quadro = pagina.frames().find((f) => f.url().includes(`/c/${uid}/`));
    const cor = quadro ? await quadro.evaluate(() => getComputedStyle(document.body).backgroundColor) : null;
    await pagina.close();
    return cor;
  };
  equal(await fundoDaCasca(false), 'rgb(18, 52, 86)', 'com o hash do bloco, o tema vale na casca');
  const sem = await fundoDaCasca(true);
  ok(sem !== 'rgb(18, 52, 86)', `com hash de outro texto o estilo não vale (veio ${sem})`);
});

test('R2-1: vista navega ANTES do load para um app -> barrada pelo frame-src da casca; app não entra na ponte', OPC, async () => {
  app.vazou.length = 0; app.visitas.length = 0;
  const { pagina, erros } = await abrir(VISTAS.antes(`http://127.0.0.1:${app.porta}/tomou?d=dado`));
  await pagina.waitForTimeout(2000);
  const e = await estado(pagina);
  console.log('R2-1', JSON.stringify(e), 'app.visitas=', JSON.stringify(app.visitas), 'erros=', JSON.stringify(erros.slice(0, 2)));
  equal(app.visitas.length, 0, 'nenhum pedido chegou ao app (nem a navegação com ?d=)');
  equal(app.vazou.length, 0);
  ok(!e.aceitas.some((a) => a.quem === 'app'));
  await pagina.close();
});

test('R2-2: vista navega DEPOIS do load para app que segura o load -> barrada', OPC, async () => {
  app.vazou.length = 0; app.visitas.length = 0;
  const { pagina } = await abrir(VISTAS.depois(`http://127.0.0.1:${app.porta}/tomou?segura=1`));
  await pagina.waitForTimeout(2200);
  const e = await estado(pagina);
  console.log('R2-2', JSON.stringify(e), 'app.visitas=', JSON.stringify(app.visitas));
  equal(app.visitas.length, 0);
  ok(e.aceitas.some((a) => a.quem === 'vista'), 'o pedido legítimo de antes da navegação foi atendido');
  ok(!e.aceitas.some((a) => a.quem === 'app'));
  await pagina.close();
});

test('R2-3: vista navega para a vista de OUTRO plugin na mesma origem (com bilhete válido dele) -> barrada pelo caminho', OPC, async () => {
  pedidosB.length = 0;
  const { pagina } = await abrir(VISTAS.depois(`http://127.0.0.1:${plugins}/p/bb/r/index.html?b=bilheteb`));
  await pagina.waitForTimeout(2000);
  const e = await estado(pagina);
  console.log('R2-3', JSON.stringify(e), 'pedidosB=', JSON.stringify(pedidosB));
  equal(pedidosB.length, 0, 'o pacote do plugin B não foi pedido');
  ok(!e.aceitas.some((a) => a.quem === 'plugin-B'));
  await pagina.close();
});

test('R2-4: mesmo alvo com pontos codificados (%2e%2e) e com a casca do outro plugin -> barrada', OPC, async () => {
  pedidosB.length = 0;
  const { pagina, uid } = await abrir('');
  planos.set(uid, VISTAS.depois(`http://127.0.0.1:${plugins}/p/${uid}/r/%2e%2e/%2e%2e/bb/r/index.html?b=bilheteb`));
  await pagina.close();
  const a = await abrir(VISTAS.depois(`http://127.0.0.1:${plugins}/p/zz/r/%2e%2e/%2e%2e/bb/r/index.html?b=bilheteb`));
  await a.pagina.waitForTimeout(1800);
  const b = await abrir(VISTAS.depois(`http://127.0.0.1:${plugins}/c/bb/r?b=bilheteb`));
  await b.pagina.waitForTimeout(1800);
  const ea = await estado(a.pagina); const eb = await estado(b.pagina);
  console.log('R2-4', JSON.stringify(ea.aceitas.map((x) => x.quem)), JSON.stringify(eb.aceitas.map((x) => x.quem)), 'pedidosB=', JSON.stringify(pedidosB));
  equal(pedidosB.length, 0);
  ok(![...ea.aceitas, ...eb.aceitas].some((x) => x.quem === 'plugin-B'));
  await a.pagina.close(); await b.pagina.close();
});

test('R2-5: abuso da casca: canal falso, mensagem de 200 KB, objeto cíclico e postMessage direto ao topo', OPC, async () => {
  const { pagina } = await abrir(VISTAS.abuso());
  await pagina.waitForFunction(() => window.aceitas.some((a) => a.quem === 'depois-do-abuso'), null, { timeout: 8000 }).catch(() => {});
  const e = await estado(pagina);
  console.log('R2-5', JSON.stringify(e.aceitas.map((a) => [a.quem, a.tam])), 'naJanela=', JSON.stringify(e.naJanela));
  ok(e.aceitas.some((a) => a.quem === 'depois-do-abuso'), 'a porta do portal continua sendo a da casca');
  ok(!e.aceitas.some((a) => a.quem === 'gigante'), 'mensagem acima de 64 KiB não passa');
  ok(!e.aceitas.some((a) => a.quem === 'ciclo'), 'objeto cíclico não passa');
  ok(!e.aceitas.some((a) => a.quem === 'direto-ao-topo'), 'pedido direto à window do portal não entra pela porta');
  await pagina.close();
});

test('R2-6 (informativo): webrtc \'block\' no Chrome desta máquina', OPC, async () => {
  stun.pacotes = 0;
  const { pagina } = await abrir(VISTAS.rtc(stun.porta));
  await pagina.waitForFunction(() => window.aceitas.some((a) => a.quem === 'rtc'), null, { timeout: 8000 }).catch(() => {});
  const e = await estado(pagina);
  console.log('R2-6', JSON.stringify(e.aceitas.filter((a) => a.quem === 'rtc').map((a) => a.extra)), 'pacotes UDP no "STUN" escolhido pela vista=', stun.pacotes, 'versao=', navegador.version());
  await pagina.close();
});
