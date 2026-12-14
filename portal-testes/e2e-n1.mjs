#!/usr/bin/env node
// Roteiro de ponta a ponta do N1 (Base-3, item 4.2): Chromium real (Playwright)
// contra o `servico` com o portal embutido, o `motor` pareado e o agente falso
// de verdade, subidos por `scripts/pilha-local.sh`.
//
// Uso:
//   scripts/pilha-local.sh --endereco 127.0.0.1:8080 --origem http://127.0.0.1:8080 > pilha.json &
//   NODE_PATH="$(npm root -g)" node portal-testes/e2e-n1.mjs --pilha pilha.json --saida /tmp/e2e
//   # ou com os dados à mão:
//   node portal-testes/e2e-n1.mjs --alvo http://127.0.0.1:8080 --senha-adm <arq> --senha-comum <arq> \
//        [--pessoa-adm ana] [--pessoa-comum bia] [--no <id>] [--ca <ca.pem>] --saida /tmp/e2e
//   # com TLS (pilha fora do laço local): o --ca (ou o "ca" da linha JSON) é obrigatório;
//   # Node confere contra ele e o Chromium ignora erro só para a chave da pilha (B-9)
//   scripts/pilha-local.sh --endereco 0.0.0.0:8443 --origem https://localhost:8443 > pilha.json &
//   node portal-testes/e2e-n1.mjs ... --sem-navegador     # só os passos sem navegador (medições HTTP, sair × SSE)
//   node portal-testes/e2e-n1.mjs ... --so 1,2,6          # só alguns passos
//
// Variáveis de ambiente (todas opcionais; os argumentos valem mais):
//   E2E_PILHA, E2E_ALVO, E2E_SENHA_ADM, E2E_SENHA_COMUM, E2E_PESSOA_ADM, E2E_PESSOA_COMUM,
//   E2E_NO, E2E_CA, E2E_SAIDA; PLAYWRIGHT_CHROME_PATH (Chrome/Chromium já instalado);
//   PLAYWRIGHT_MODULE (caminho do módulo); NODE_PATH (pasta global do npm).
//
// Grava <saida>/relatorio.json (cada passo com ok, tempo e detalhe) e as
// capturas da matriz; sai com código 1 se algum passo falhar. Não usa
// internet: só o alvo.

import { createRequire } from 'node:module';
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import { isIP } from 'node:net';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';

// ---------------------------------------------------------------- argumentos
const argv = process.argv.slice(2);
const arg = (n, env) => {
  const i = argv.indexOf(n);
  if (i >= 0 && argv[i + 1] !== undefined) return argv[i + 1];
  return env ? process.env[env] : undefined;
};
const tem = (n) => argv.includes(n);

function lerPilha(caminho) {
  if (!caminho) return {};
  const linhas = readFileSync(caminho, 'utf8').split('\n').map((l) => l.trim()).filter((l) => l.startsWith('{'));
  if (!linhas.length) throw new Error(`${caminho}: sem a linha JSON da pilha`);
  return JSON.parse(linhas[linhas.length - 1]);
}

export function configurar() {
  const pilha = lerPilha(arg('--pilha', 'E2E_PILHA'));
  const pessoas = Array.isArray(pilha.pessoas) ? pilha.pessoas : [];
  const adm = pessoas.find((p) => p.papel === 'administrador') || {};
  const comum = pessoas.find((p) => p.papel !== 'administrador') || {};
  const cfg = {
    alvo: (arg('--alvo', 'E2E_ALVO') || pilha.alvo || '').replace(/\/$/, ''),
    pessoaAdm: arg('--pessoa-adm', 'E2E_PESSOA_ADM') || adm.pessoa || 'ana',
    pessoaComum: arg('--pessoa-comum', 'E2E_PESSOA_COMUM') || comum.pessoa || 'bia',
    senhaAdmArq: arg('--senha-adm', 'E2E_SENHA_ADM') || adm.senha_arquivo,
    senhaComumArq: arg('--senha-comum', 'E2E_SENHA_COMUM') || comum.senha_arquivo,
    no: arg('--no', 'E2E_NO') || pilha.no || null,
    ca: arg('--ca', 'E2E_CA') || pilha.ca || null,
    saida: arg('--saida', 'E2E_SAIDA'),
    semNavegador: tem('--sem-navegador'),
    so: (arg('--so') || '').split(',').map((x) => x.trim()).filter(Boolean),
  };
  const faltam = ['alvo', 'senhaAdmArq', 'senhaComumArq', 'saida'].filter((k) => !cfg[k]);
  if (faltam.length) throw new Error(`faltam: ${faltam.join(', ')} (veja o cabeçalho de portal-testes/e2e-n1.mjs)`);
  cfg.senhaAdm = readFileSync(cfg.senhaAdmArq, 'utf8').replace(/\n$/, '');
  cfg.senhaComum = readFileSync(cfg.senhaComumArq, 'utf8').replace(/\n$/, '');
  cfg.https = cfg.alvo.startsWith('https:');
  // B-9 (resposta: a, com a correção da Base-3b, item 3): com https, toda
  // chamada por Node confere o certificado contra a autoridade da pilha.
  if (cfg.https && !(cfg.ca && existsSync(cfg.ca))) {
    throw new Error(`alvo https exige --ca <ca.pem> (a autoridade da pilha, "ca" na linha JSON): ${cfg.ca || 'ausente'}`);
  }
  cfg.caPem = cfg.https ? readFileSync(cfg.ca) : undefined;
  return cfg;
}

/**
 * SPKI (SHA-256, base64) do certificado que a pilha apresenta, lido por uma
 * conexão TLS conferida contra a autoridade da pilha. O Chromium ignora erro
 * de certificado só para essa chave (`--ignore-certificate-errors-spki-list`),
 * ou seja, só para a interface de consumo da pilha; qualquer outro
 * certificado segue a verificação normal (B-9; Base-3b, item 3).
 */
export function spkiDoAlvo(cfg) {
  return new Promise((ok, falha) => {
    const u = new URL(cfg.alvo);
    const host = u.hostname.replace(/^\[|\]$/g, '');
    const s = tls.connect({ host, port: Number(u.port || 443), servername: isIP(host) ? undefined : host, ca: cfg.caPem, minVersion: 'TLSv1.3' }, () => {
      try {
        const der = s.getPeerX509Certificate().publicKey.export({ type: 'spki', format: 'der' });
        ok(createHash('sha256').update(der).digest('base64'));
      } catch (e) {
        falha(e);
      } finally {
        s.end();
      }
    });
    s.on('error', falha);
  });
}

// ---------------------------------------------------------------- HTTP cru (Node)
function pedir(cfg, metodo, caminho, { cab = {}, corpo } = {}) {
  return new Promise((ok, falha) => {
    const u = new URL(cfg.alvo + caminho);
    const mod = u.protocol === 'https:' ? https : http;
    const dados = corpo === undefined ? null : Buffer.from(typeof corpo === 'string' ? corpo : JSON.stringify(corpo));
    const h = { ...cab };
    if (dados) {
      h['Content-Type'] ||= 'application/json';
      h['Content-Length'] = dados.length;
    }
    const r = mod.request(u, { method: metodo, headers: h, ca: cfg.caPem, agent: false }, (res) => {
      const partes = [];
      res.on('data', (c) => partes.push(c));
      res.on('end', () => {
        const b = Buffer.concat(partes);
        let json = null;
        try {
          json = JSON.parse((res.headers['content-encoding'] === 'gzip' ? gunzipSync(b) : b).toString('utf8'));
        } catch { /* não é JSON */ }
        ok({ status: res.statusCode, cab: res.headers, corpo: b, json });
      });
    });
    r.on('error', falha);
    if (dados) r.write(dados);
    r.end();
  });
}

/** Abre um SSE e devolve { status, fechou: Promise<ms>, fechar() }. */
function abrirSse(cfg, caminho, cab) {
  return new Promise((ok, falha) => {
    const u = new URL(cfg.alvo + caminho);
    const mod = u.protocol === 'https:' ? https : http;
    const r = mod.request(u, { method: 'GET', headers: { Accept: 'text/event-stream', 'Sec-Fetch-Site': 'same-origin', ...cab }, ca: cfg.caPem, agent: false }, (res) => {
      let fim;
      const fechou = new Promise((f) => { fim = f; });
      res.on('data', () => {});
      res.on('end', () => fim(Date.now()));
      res.on('close', () => fim(Date.now()));
      res.on('error', () => fim(Date.now()));
      ok({ status: res.statusCode, fechou, fechar: () => r.destroy() });
    });
    r.on('error', falha);
    r.end();
  });
}

async function entrarApi(cfg, pessoa, senha) {
  const r = await pedir(cfg, 'POST', '/api/v1/sessao-web/entrar', { cab: { Origin: cfg.alvo }, corpo: { pessoa, senha } });
  const sc = [].concat(r.cab['set-cookie'] || []);
  const cookie = sc.length ? sc[0].split(';')[0] : null;
  return { status: r.status, cookie, setCookie: sc[0] || '' };
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const percentil = (v, p) => {
  const s = [...v].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(s.length * p))];
};

// ---------------------------------------------------------------- passo 3: pedaços por evento
/**
 * Passo 3: roda na página antes de abrir a conversa. Envolve o `fetch` do fluxo SSE da
 * sessão (`/api/v1/sessoes/<id>/fluxo`, o mesmo que `sse.js` usa) com `tee()`: a tela recebe o
 * corpo inteiro como antes e a cópia registra, na ordem de chegada, cada evento
 * `mensagem.pedaco` de prosa (sem `de: pedido` nem `de: raciocinio`), sem repetir `evento_id` na
 * retomada. Um `MutationObserver` conta as vezes que a tela muda o texto da última prosa (o que
 * ela emite). Nada amostra a tela por tempo: o resultado não depende da carga da máquina.
 * Autossuficiente (vai por `page.evaluate`); `g` existe para o teste de unidade.
 */
export function instrumentarFluxo(g = globalThis) {
  if (g.__e2ePedacos) return g.__e2ePedacos.conexoes;
  const reg = { conexoes: 0, eventos: [], ids: [], mudancasTela: 0, ultimoTela: '' };
  g.__e2ePedacos = reg;
  const RE = /\/api\/v1\/sessoes\/[^/?#]+\/fluxo(\?|$)/;
  const original = g.fetch;
  const analisar = (bloco) => {
    const dados = [];
    for (const l of bloco.split('\n')) if (l.startsWith('data:')) dados.push(l.slice(5).replace(/^ /, ''));
    if (!dados.length) return;
    let env = null;
    try { env = JSON.parse(dados.join('\n')); } catch { return; }
    if (!env || env.nome !== 'mensagem.pedaco') return;
    const d = env.dados && typeof env.dados === 'object' ? env.dados : {};
    if (d.de === 'pedido' || d.de === 'raciocinio') return;
    const id = Number(env.evento_id);
    if (Number.isFinite(id) && reg.ids.includes(id)) return;
    if (Number.isFinite(id)) reg.ids.push(id);
    reg.eventos.push({ id: Number.isFinite(id) ? id : null, texto: typeof d.texto === 'string' ? d.texto : '' });
  };
  g.fetch = async function fetchMedido(url, op) {
    const resp = await original.call(g, url, op);
    const u = typeof url === 'string' ? url : String((url && url.url) || url);
    if (!RE.test(u) || !resp.ok || !resp.body || typeof resp.body.tee !== 'function') return resp;
    reg.conexoes += 1;
    const [paraTela, copia] = resp.body.tee();
    (async () => {
      const leitor = copia.getReader();
      const dec = new TextDecoder();
      let buf = '';
      for (;;) {
        const { done, value } = await leitor.read();
        if (done) break;
        buf = (buf + dec.decode(value, { stream: true })).replace(/\r\n?/g, '\n');
        let i;
        while ((i = buf.indexOf('\n\n')) >= 0) { analisar(buf.slice(0, i)); buf = buf.slice(i + 2); }
      }
    })().catch(() => {});
    return new Response(paraTela, { status: resp.status, statusText: resp.statusText, headers: resp.headers });
  };
  if (typeof g.MutationObserver === 'function' && g.document && g.document.body) {
    new g.MutationObserver(() => {
      const ps = g.document.querySelectorAll('#conversa .prosa');
      const t = ps.length ? ps[ps.length - 1].textContent : '';
      if (t && t !== reg.ultimoTela) { reg.ultimoTela = t; reg.mudancasTela += 1; }
    }).observe(g.document.body, { subtree: true, childList: true, characterData: true });
  }
  return reg.conexoes;
}

const normalizarTexto = (t) => String(t || '').replace(/\s+/g, ' ').trim();

/**
 * Julga o passo 3 pelos eventos registrados por `instrumentarFluxo`: chegou aos pedaços (≥ 3
 * eventos), em ordem (`evento_id` crescente, filler `#NNNN` do agente falso crescente e o texto
 * final da tela contém os pedaços juntos na ordem de chegada) e o último pedaço é o do fim.
 */
export function avaliarPedacos(reg, textoFinal, fim = /Fim da resposta em pedaços\./) {
  const eventos = (reg && Array.isArray(reg.eventos)) ? reg.eventos : [];
  const ids = eventos.map((e) => e.id).filter((x) => x !== null);
  const idsCrescentes = ids.every((x, i) => i === 0 || x > ids[i - 1]);
  const numeros = eventos.map((e) => /^#(\d+)/.exec(e.texto)).filter(Boolean).map((m) => Number(m[1]));
  const fillerCrescente = numeros.every((x, i) => i === 0 || x > numeros[i - 1]);
  const juntos = normalizarTexto(eventos.map((e) => e.texto).join(''));
  const final = normalizarTexto(textoFinal);
  return {
    pedacos: eventos.length,
    emOrdem: idsCrescentes && fillerCrescente && juntos.length > 0 && final.includes(juntos),
    ultimo: eventos.length > 0 && fim.test(eventos[eventos.length - 1].texto) && fim.test(final),
    juntos,
    final,
  };
}

// ---------------------------------------------------------------- relatório
class Relatorio {
  constructor(cfg) {
    this.cfg = cfg;
    this.passos = [];
    this.inicio = new Date().toISOString();
  }
  async passo(id, nome, fn) {
    if (this.cfg.so.length && !this.cfg.so.includes(String(id))) return null;
    const t = Date.now();
    const det = { verificacoes: [] };
    const v = {
      ok: (cond, msg) => { det.verificacoes.push({ ok: !!cond, msg }); if (!cond) throw new Error(msg); },
      nota: (k, x) => { det[k] = x; },
    };
    let ok = true;
    let erro = null;
    try {
      await fn(v, det);
    } catch (e) {
      ok = false;
      erro = String(e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : e);
    }
    const r = { passo: id, nome, ok, tempo_ms: Date.now() - t, detalhe: det, erro };
    this.passos.push(r);
    console.log(`${ok ? 'PASS' : 'FAIL'} ${id}. ${nome} (${r.tempo_ms} ms)${erro ? ` — ${erro}` : ''}`);
    return r;
  }
  gravar() {
    mkdirSync(this.cfg.saida, { recursive: true });
    const ok = this.passos.every((p) => p.ok);
    const corpo = { alvo: this.cfg.alvo, inicio: this.inicio, fim: new Date().toISOString(), ok, sem_navegador: this.cfg.semNavegador, passos: this.passos };
    writeFileSync(join(this.cfg.saida, 'relatorio.json'), JSON.stringify(corpo, null, 2) + '\n');
    return ok;
  }
}

// ---------------------------------------------------------------- passos sem navegador
/** Passo 6 (parte de rede): sair derruba os dois fluxos do mesmo cookie em ≤ 1 s. */
export async function sairDerrubaFluxos(cfg, v, cookie, sair) {
  const g = await abrirSse(cfg, '/api/v1/fluxo', { Cookie: cookie });
  const c1 = await abrirSse(cfg, '/v1/fluxo', { Cookie: cookie });
  v.ok(g.status === 200, `/api/v1/fluxo com cookie: ${g.status}`);
  v.ok(c1.status === 200, `/v1/fluxo com cookie: ${c1.status}`);
  await esperar(300);
  const t0 = Date.now();
  await sair();
  const prazo = (p) => Promise.race([p, esperar(1500).then(() => null)]);
  const [fg, fc] = await Promise.all([prazo(g.fechou), prazo(c1.fechou)]);
  g.fechar();
  c1.fechar();
  v.ok(fg !== null && fg - t0 <= 1000, `/api/v1/fluxo caiu em ${fg === null ? '> 1,5 s' : `${fg - t0} ms`}`);
  v.ok(fc !== null && fc - t0 <= 1000, `/v1/fluxo caiu em ${fc === null ? '> 1,5 s' : `${fc - t0} ms`}`);
  v.nota('queda_ms', { api_v1_fluxo: fg - t0, v1_fluxo: fc - t0 });
  for (const c of ['/api/v1/fluxo', '/v1/fluxo']) {
    const r = await abrirSse(cfg, c, { Cookie: cookie });
    r.fechar();
    v.ok(r.status === 401, `${c} reaberto com o cookie: ${r.status}`);
  }
}

/** Passo 8 (parte de rede): GET / p95 em 50 pedidos e bytes comprimidos da primeira carga. */
export async function medirRede(cfg, v) {
  const tempos = [];
  for (let i = 0; i < 50; i++) {
    const t = process.hrtime.bigint();
    const r = await pedir(cfg, 'GET', '/', { cab: { 'Accept-Encoding': 'gzip' } });
    tempos.push(Number(process.hrtime.bigint() - t) / 1e6);
    v.ok(r.status === 200, `GET / ${r.status}`);
  }
  const p95 = percentil(tempos, 0.95);
  v.nota('get_raiz_p95_ms', Math.round(p95 * 100) / 100);
  v.ok(p95 <= 50, `GET / p95 ${p95.toFixed(2)} ms (≤ 50 ms, C-33)`);
  // Primeira carga: o HTML e tudo o que ele e os módulos/CSS pedem.
  const r = await pedir(cfg, 'GET', '/', { cab: { 'Accept-Encoding': 'gzip' } });
  const html = gunzipSync(r.corpo).toString('utf8');
  // Rota SPA da marca (`<a href="/caixa">`): confirma 200 text/html (C-6) e não conta como ativo estático.
  const rCaixa = await pedir(cfg, 'GET', '/caixa', { cab: { Accept: 'text/html', 'Accept-Encoding': 'gzip' } });
  v.ok(rCaixa.status === 200, `GET /caixa (HTML): ${rCaixa.status}`);
  const fila = [...html.matchAll(/(?:href|src)="(\/[^"]+)"/g)]
    .map((m) => m[1])
    .filter((u) => u !== '/' && u !== '/caixa');
  const vistos = new Map([['/', r.corpo.length]]);
  while (fila.length) {
    const u = fila.pop();
    if (vistos.has(u)) continue;
    const x = await pedir(cfg, 'GET', u, { cab: { 'Accept-Encoding': 'gzip' } });
    v.ok(x.status === 200, `${u}: ${x.status}`);
    vistos.set(u, x.corpo.length);
    const texto = x.cab['content-encoding'] === 'gzip' ? gunzipSync(x.corpo).toString('utf8') : null;
    if (!texto) continue;
    const base = u.slice(0, u.lastIndexOf('/') + 1);
    const rel = [...texto.matchAll(/(?:from|import)\s*\(?\s*['"](\.{1,2}\/[^'"]+)['"]/g), ...texto.matchAll(/url\(\s*["']?(\.{1,2}\/[^"')]+)["']?\s*\)/g)].map((m) => m[1]);
    for (const f of rel) fila.push(new URL(f, `http://x${base}`).pathname);
    if (u.endsWith('.webmanifest')) for (const i of JSON.parse(texto).icons || []) fila.push(i.src);
  }
  // C-33 em 2 faixas (PS-C4, PS-G10): o pacote inicial não conta fontes nem os
  // módulos `ativos/<versão>/*/lazy/` (alcançados por import() dinâmico), e cada
  // módulo lazy tem teto próprio.
  const ehLazy = (u) => /^\/ativos\/[0-9a-f]{16}\/[^/]+\/lazy\//.test(u);
  // Os PNG do PWA moram em ativos/pwa/lazy/ e caem na Faixa 2 pela mesma regra do Rust.
  const semFontes = [...vistos].filter(([u]) => !u.endsWith('.woff2') && !ehLazy(u)).reduce((s, [, n]) => s + n, 0);
  const lazy = [...vistos].filter(([u]) => ehLazy(u));
  const total = [...vistos.values()].reduce((s, n) => s + n, 0);
  v.nota('primeira_carga', {
    arquivos: vistos.size,
    bytes_comprimidos_sem_fontes: semFontes,
    bytes_comprimidos_com_fontes: total,
    modulos_lazy: lazy.length,
    maior_lazy: lazy.reduce((m, [, n]) => Math.max(m, n), 0),
  });
  v.ok(semFontes <= 150 * 1024, `pacote inicial ${semFontes} bytes (≤ 150 KiB, C-33 faixa 1)`);
  for (const [u, n] of lazy) v.ok(n <= 60 * 1024, `${u}: ${n} bytes (≤ 60 KiB, C-33 faixa 2)`);
  v.ok(![...vistos.keys()].some((u) => /^\/ativos\/(?![0-9a-f]{16}\/)/.test(u)), 'nenhum ativo sem versão');
}

// ---------------------------------------------------------------- Playwright
async function carregarPlaywright() {
  // `import { chromium } from 'playwright'`, dinâmico: sem o pacote, os
  // passos sem navegador (--sem-navegador) continuam rodando. O import ESM
  // não olha NODE_PATH; por isso, depois, a busca por createRequire.
  const erros = [];
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright'].filter(Boolean)) {
    try {
      const { chromium } = await import(nome);
      if (chromium) return { chromium };
    } catch (e) {
      erros.push(`import ${nome}: ${e.code || e.message}`);
    }
  }
  const req = createRequire(import.meta.url);
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core', '@playwright/test'].filter(Boolean)) {
    try {
      const m = req(nome);
      if (m && m.chromium) return m;
    } catch (e) {
      erros.push(`${nome}: ${e.code || e.message}`);
    }
  }
  throw new Error(`Playwright não encontrado (${erros.join('; ')}). Rode com NODE_PATH="$(npm root -g)".`);
}

function monitor() {
  window.__csp = [];
  document.addEventListener('securitypolicyviolation', (e) => {
    window.__csp.push({ diretiva: e.violatedDirective, bloqueado: e.blockedURI });
  }, true);
}

/** Medidas de layout (roda na página): rolagem lateral, menor letra, alvos < 40 px. */
function medirLayout(comAlvos) {
  const de = document.documentElement;
  const r = { rolagem_lateral: de.scrollWidth - de.clientWidth, menor_fonte: Infinity, fonte_el: '', alvos: [] };
  const visivel = (el) => {
    if (el.checkVisibility && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const b = el.getBoundingClientRect();
    return b.width > 0 && b.height > 0;
  };
  const desc = (el) => `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${typeof el.className === 'string' && el.className ? `.${el.className.trim().split(/\s+/).slice(0, 2).join('.')}` : ''}`;
  const SEL = 'button, a[href], input:not([type="hidden"]), select, textarea, summary, [role="button"], [role="tab"], [role="menuitem"]';
  for (const el of document.body.querySelectorAll('*')) {
    if (!visivel(el)) continue;
    if ([...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())) {
      const fs = parseFloat(getComputedStyle(el).fontSize);
      if (fs < r.menor_fonte) { r.menor_fonte = fs; r.fonte_el = desc(el); }
    }
    if (comAlvos && el.matches(SEL) && !(el.tagName === 'A' && el.closest('p, li'))) {
      const b = el.getBoundingClientRect();
      if (b.width < 39.5 || b.height < 39.5) r.alvos.push(`${desc(el)} ${Math.round(b.width)}×${Math.round(b.height)}`);
    }
  }
  r.alvos = r.alvos.slice(0, 12);
  return r;
}

async function comNavegador(cfg, rel) {
  const pw = await carregarPlaywright();
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  if (cfg.https) {
    // Só a chave da interface de consumo da pilha, conferida contra a
    // autoridade dela; sem ignoreHTTPSErrors no contexto (B-9).
    const spki = await spkiDoAlvo(cfg);
    lanc.args = [`--ignore-certificate-errors-spki-list=${spki}`];
    console.log(`TLS: certificado de ${cfg.alvo} conferido contra ${cfg.ca}; o Chromium ignora erro de certificado só para a chave ${spki}`);
  }
  const nav = await pw.chromium.launch(lanc);
  const RE_FLUXO = /\/(api\/)?v1\/(sessoes\/[^/?#]+\/)?fluxo(\?|$)/;

  /** Contexto monitorado. `toleraSse`: queda de SSE esperada (sair). */
  async function contexto({ largura = 1440, altura = 900, tema = 'claro', aceitar = [] } = {}) {
    const movel = largura <= 430;
    const ctx = await nav.newContext({
      viewport: { width: largura, height: altura }, colorScheme: tema === 'escuro' ? 'dark' : 'light',
      isMobile: movel, hasTouch: movel, deviceScaleFactor: movel ? 2 : 1, baseURL: cfg.alvo, locale: 'pt-BR',
      ignoreHTTPSErrors: false,
    });
    await ctx.addInitScript(monitor);
    const page = await ctx.newPage();
    const obs = { console: [], rede: [], falhas: [], externas: [], toleraSse: false };
    const aceito = (s, u) => aceitar.some((a) => (typeof a === 'number' ? a === s : a.status === s && a.re.test(u)));
    page.on('console', (m) => {
      if (m.type() !== 'error') return;
      const st = /status of (\d{3})/.exec(m.text());
      if (st && aceitar.some((a) => (typeof a === 'number' ? a : a.status) === Number(st[1]))) return;
      if (obs.toleraSse && /ERR_INCOMPLETE_CHUNKED_ENCODING|ERR_ABORTED/.test(m.text())) return;
      obs.console.push(m.text());
    });
    page.on('pageerror', (e) => obs.console.push(`pageerror: ${e.message}`));
    page.on('request', (r) => {
      const u = r.url();
      if (!u.startsWith(cfg.alvo) && !/^(data|blob|about):/.test(u)) obs.externas.push(u);
    });
    page.on('response', (r) => {
      const u = r.url().replace(cfg.alvo, '');
      if (r.status() >= 400 && !aceito(r.status(), u)) obs.rede.push(`${r.status()} ${r.request().method()} ${u}`);
    });
    page.on('requestfailed', (r) => {
      const t = (r.failure() && r.failure().errorText) || '';
      const u = r.url().replace(cfg.alvo, '');
      if (/ERR_ABORTED/.test(t) && ['fetch', 'xhr', 'document', 'eventsource'].includes(r.resourceType())) return;
      if (obs.toleraSse && RE_FLUXO.test(u)) return;
      obs.falhas.push(`${t} ${u}`);
    });
    const conferir = async (v, rot) => {
      const csp = await page.evaluate(() => window.__csp || []).catch(() => []);
      v.ok(csp.length === 0, `${rot}: violação de CSP ${JSON.stringify(csp.slice(0, 3))}`);
      v.ok(obs.console.length === 0, `${rot}: erro de console ${obs.console.slice(0, 3).join(' | ')}`);
      v.ok(obs.rede.length === 0, `${rot}: resposta ≥ 400 ${obs.rede.slice(0, 3).join(' | ')}`);
      v.ok(obs.falhas.length === 0, `${rot}: pedido falho ${obs.falhas.slice(0, 3).join(' | ')}`);
      v.ok(obs.externas.length === 0, `${rot}: pedido fora da origem ${obs.externas.slice(0, 3).join(' | ')}`);
    };
    return { ctx, page, obs, conferir };
  }

  // A tela de acesso tem dois formulários (conta e token): todo seletor nela
  // passa pelo formulário de conta, achado pelo rótulo (modo estrito; Base-3b, item 2).
  const formConta = (page) => page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  async function preencherConta(page, pessoa, senha) {
    await formConta(page).locator('input[name="pessoa"]').fill(pessoa);
    await formConta(page).locator('input[name="senha"]').fill(senha);
    await formConta(page).locator('button[type="submit"]').click();
  }
  async function entrarFormulario(page, pessoa, senha) {
    await page.goto('/');
    await formConta(page).waitFor({ timeout: 10000 });
    await preencherConta(page, pessoa, senha);
  }

  const estado = {};
  // A primeira carga sem cookie pede /api/v1/sessao-web/atual e recebe 401 (declarado).
  const ACEITOS_LOGIN = [{ status: 401, re: /^\/api\/v1\/sessao-web\/(atual|entrar)$/ }];
  const adm = await contexto({ aceitar: ACEITOS_LOGIN });
  try {
    // 1. entrar
    await rel.passo(1, 'entrar pelo formulário como administradora; senha errada mostra a mensagem certa', async (v) => {
      await entrarFormulario(adm.page, cfg.pessoaAdm, `${cfg.senhaAdm}-errada`);
      const alerta = adm.page.locator('#acesso .alerta[role="alert"]:not([hidden])');
      await alerta.waitFor({ timeout: 8000 });
      v.ok((await alerta.innerText()).trim() === 'Pessoa ou senha incorretas.', `mensagem: ${await alerta.innerText()}`);
      await preencherConta(adm.page, cfg.pessoaAdm, cfg.senhaAdm);
      await adm.page.locator('#casca:not([hidden])').waitFor({ timeout: 10000 });
      const ck = (await adm.ctx.cookies()).find((c) => /motor_web/i.test(c.name));
      v.ok(ck && ck.httpOnly && ck.sameSite === 'Strict', `cookie HttpOnly SameSite=Strict: ${JSON.stringify(ck && { n: ck.name, h: ck.httpOnly, s: ck.sameSite })}`);
      estado.cookieAdm = `${ck.name}=${ck.value}`;
      await adm.conferir(v, 'entrar');
    });

    // : Conexões abre em Servidores; o cartão completo do nó (autorizados, sessões, revogar) fica
    // na tela de pareamento, aberta pelo "Detalhe" do nó no painel.
    const abrirDetalheNo = async (page, no) => {
      await page.locator('#aba-conexoes').click();
      const card = no
        ? page.locator(`#vista-conexoes article.srv-card[data-servidor-id="${no}"]`)
        : page.locator('#vista-conexoes article.srv-card').filter({ has: page.locator('[data-acao="detalhe-no"]') }).first();
      await card.locator('[data-acao="detalhe-no"]').click({ timeout: 10000 });
      await page.waitForURL('**/conexoes/servidores/parear', { timeout: 5000 });
    };

    // 2. conexões › servidores › detalhe do nó, autorizar a comum e a visão dela
    await rel.passo(2, 'lista de máquinas; autorizar a pessoa comum; visão dela (S-22)', async (v) => {
      const p = adm.page;
      await abrirDetalheNo(p, cfg.no);
      const cartao = cfg.no ? p.locator(`.cartao-no[data-no="${cfg.no}"]`) : p.locator('.cartao-no').first();
      await cartao.waitFor({ timeout: 10000 });
      estado.no = cfg.no || (await cartao.getAttribute('data-no'));
      v.ok(/você é dono/.test(await cartao.innerText()), 'administradora é dona da máquina');
      await cartao.locator('[data-acao="autorizados"]').click();
      const dlg = p.locator('dialog[open]').last();
      await dlg.locator('input[aria-label="Identificador da pessoa"]').fill(cfg.pessoaComum);
      await dlg.getByRole('button', { name: 'Adicionar', exact: true }).click();
      await dlg.getByRole('button', { name: 'Salvar', exact: true }).click();
      await p.locator(`.cartao-no[data-no="${estado.no}"] [data-autorizados]`).filter({ hasText: cfg.pessoaComum }).waitFor({ timeout: 8000 });
      await adm.conferir(v, 'autorizar');
      const comum = await contexto({ aceitar: ACEITOS_LOGIN });
      try {
        await entrarFormulario(comum.page, cfg.pessoaComum, cfg.senhaComum);
        await comum.page.locator('#casca:not([hidden])').waitFor({ timeout: 10000 });
        await abrirDetalheNo(comum.page, estado.no);
        const c = comum.page.locator(`.cartao-no[data-no="${estado.no}"]`);
        await c.waitFor({ timeout: 10000 });
        const selo = await c.locator('.selo').first().innerText();
        v.ok(/^autorizado/.test(selo), `selo de autorizada: ${selo}`);
        v.ok((await c.locator('[data-acao="autorizados"]').count()) === 0, 'sem gestão de autorizados (S-21)');
        v.ok((await c.locator('[data-acao="revogar"]').count()) === 0, 'sem revogação');
        v.ok((await c.locator('[data-autorizados]').count()) === 0, 'sem a lista (B-7)');
        v.ok((await c.locator('[data-acao="abrir-no"]').count()) === 1, 'pode abrir conversa na máquina (S-22)');
        await comum.page.screenshot({ path: join(cfg.saida, 'passo2-comum-nos.png'), fullPage: true });
        await comum.conferir(v, 'visão da comum');
      } finally {
        await comum.ctx.close();
      }
    });

    // 3. sessão e texto ao vivo
    await rel.passo(3, 'abrir conversa na máquina, mandar pedido e ver o texto chegar ao vivo, em ordem', async (v) => {
      const p = adm.page;
      // : conta os eventos de pedaço que a tela recebe pelo fluxo, não amostras por tempo.
      await p.evaluate(instrumentarFluxo);
      await p.locator('#aba-conversas').click();
      await p.locator('#vista-conversas [data-acao="nova-sessao"]').click();
      const dlg = p.locator('dialog[open]').last();
      await dlg.locator('[data-pasta]').first().waitFor({ timeout: 10000 });
      if (estado.no) await dlg.locator('select[name="no"]').selectOption(estado.no).catch(() => null);
      await dlg.locator('[data-pasta]').first().click();
      await dlg.locator('[data-acao="confirmar-nova"]').click();
      await p.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 20000 });
      estado.sessao = await p.evaluate(() => (location.pathname.match(/\/sessoes\/([^/]+)/) || [])[1] || null);
      await p.waitForFunction(() => window.__e2ePedacos && window.__e2ePedacos.conexoes > 0, null, { timeout: 20000 });
      await p.locator('#conversa .comp-texto').fill('Conte em pedaços, por favor.');
      await p.locator('#conversa [data-acao="enviar"]').click();
      // Espera o evento do último pedaço chegar e a tela fechar o turno (esperas por condição, sem amostrar estados).
      await p.waitForFunction(() => (window.__e2ePedacos.eventos || []).some((e) => /Fim da resposta em pedaços\./.test(e.texto)), null, { timeout: 30000 });
      await p.locator('#conversa .divisor-turno').last().waitFor({ timeout: 10000 });
      const reg = await p.evaluate(() => window.__e2ePedacos);
      const final = await p.locator('#conversa .prosa').last().innerText().catch(() => '');
      const r = avaliarPedacos(reg, final);
      v.nota('pedacos', { eventos: r.pedacos, conexoes_fluxo: reg.conexoes, mudancas_na_tela: reg.mudancasTela });
      v.ok(r.pedacos >= 3, `texto chegou aos pedaços (${r.pedacos} eventos mensagem.pedaco recebidos)`);
      v.ok(r.emOrdem, `em ordem (evento_id e #NNNN crescentes; a tela mostra os pedaços juntos): ${JSON.stringify({ juntos: r.juntos.slice(0, 120), final: r.final.slice(0, 120) })}`);
      v.ok(r.ultimo, 'último pedaço chegou');
      v.ok(reg.mudancasTela >= 1, `a tela atualizou o texto (${reg.mudancasTela} mudanças)`);
      v.nota('sessao', estado.sessao);
      await adm.conferir(v, 'sessão');
    });

    // 4. permissão
    await rel.passo(4, 'cartão de permissão com sinais de M-73 e fora da pasta; aprovar um, negar outro', async (v) => {
      const p = adm.page;
      await p.locator('#conversa .comp-texto').fill('Faça a edição que pede permissão.');
      await p.locator('#conversa [data-acao="enviar"]').click();
      const c1 = p.locator('#conversa .permissao').filter({ has: p.locator('.perm-opcoes') }).first();
      await c1.waitFor({ timeout: 15000 });
      v.ok((await c1.locator('.u-oculto').count()) >= 1, 'caracteres de direção e largura zero revelados (M-73)');
      v.ok(/Fora da pasta da sessão/.test(await c1.locator('.perm-fora').innerText()), 'marca de fora da pasta');
      const pedido1 = await c1.getAttribute('data-pedido');
      await c1.locator('button[data-tipo="permitir_uma_vez"]').click();
      await p.locator(`#conversa .permissao[data-pedido="${pedido1}"] .perm-resultado.permitida`).waitFor({ timeout: 8000 });
      const c2 = p.locator('#conversa .permissao').filter({ has: p.locator('.perm-opcoes') }).first();
      await c2.waitFor({ timeout: 15000 });
      const pedido2 = await c2.getAttribute('data-pedido');
      v.ok(pedido2 !== pedido1, 'segundo pedido');
      v.ok((await c2.locator('.u-oculto').count()) >= 1, 'segundo cartão também revela M-73');
      await c2.locator('button[data-tipo="negar_uma_vez"]').click();
      await p.locator(`#conversa .permissao[data-pedido="${pedido2}"] .perm-resultado.negada`).waitFor({ timeout: 8000 });
      await p.locator('#conversa .linha-tempo').filter({ hasText: 'Fim das edições.' }).waitFor({ timeout: 15000 });
      // Efeito no turno: a ferramenta aprovada concluiu e a negada falhou.
      // Por Node, com o certificado conferido contra a autoridade da pilha (B-9).
      const r = await pedir(cfg, 'GET', `/api/v1/sessoes/${estado.sessao}/eventos?desde_evento=0&limite=5000`, { cab: { Cookie: estado.cookieAdm, Accept: 'application/json', Origin: cfg.alvo, 'Sec-Fetch-Site': 'same-origin' } });
      v.ok(r.status === 200, `eventos da sessão: ${r.status}`);
      const evs = (r.json && r.json.eventos) || [];
      const fer = new Map();
      for (const e of evs) if (e.nome === 'ferramenta' && e.dados && e.dados.chamada) fer.set(e.dados.chamada, e.dados.estado);
      const estados = [...fer.values()];
      v.nota('ferramentas', Object.fromEntries(fer));
      v.ok(estados.includes('concluida'), `ferramenta aprovada concluída: ${estados}`);
      v.ok(estados.includes('falhou'), `ferramenta negada terminou em falhou: ${estados}`);
      await p.screenshot({ path: join(cfg.saida, 'passo4-permissao.png'), fullPage: true });
      await adm.conferir(v, 'permissão');
    });

    // 5. fila
    await rel.passo(5, 'fila: três pedidos com turno lento, editar, tirar, parar (cancelado, fila parada) e soltar', async (v) => {
      const p = adm.page;
      // W-24, C-22 (Base-3b, item 1): cada pedido digitado sai num POST /mensagens,
      // mesmo quando é digitado com o envio anterior ainda em voo.
      const mandados = [];
      const aoPedido = (q) => {
        if (q.method() === 'POST' && /\/api\/v1\/sessoes\/[^/]+\/mensagens$/.test(new URL(q.url()).pathname)) {
          try { mandados.push(JSON.parse(q.postData() || '{}').texto); } catch { mandados.push(null); }
        }
      };
      p.on('request', aoPedido);
      const enviar = async (t) => {
        await p.locator('#conversa .comp-texto').fill(t);
        await p.locator('#conversa [data-acao="enviar"]').click();
      };
      await enviar('Faça um turno lento.');
      await p.locator('#conversa [data-acao="parar"]:visible').waitFor({ timeout: 10000 });
      for (const t of ['rápido um', 'rápido dois', 'rápido três']) await enviar(t);
      const itens = p.locator('#conversa .fila .fila-item');
      await p.waitForFunction(() => document.querySelectorAll('#conversa .fila .fila-item').length === 3, null, { timeout: 8000 }).catch(() => null);
      await p.waitForFunction(() => document.querySelector('#conversa .comp-texto').value === '', null, { timeout: 8000 }).catch(() => null);
      p.off('request', aoPedido);
      v.nota('post_mensagens', mandados);
      v.ok(JSON.stringify(mandados) === JSON.stringify(['Faça um turno lento.', 'rápido um', 'rápido dois', 'rápido três']), `4 POST /mensagens, um por pedido digitado: ${JSON.stringify(mandados)}`);
      v.ok((await p.locator('#conversa .comp-texto').inputValue()) === '', 'compositor vazio depois do último envio');
      v.ok((await itens.count()) === 3, `3 itens na fila: ${await itens.count()}`);
      await itens.nth(0).locator('[data-acao="editar"]').click();
      await itens.nth(0).locator('textarea').fill('rápido um editado');
      await itens.nth(0).locator('[data-acao="salvar"]').click();
      await p.locator('#conversa .fila .fila-item .txt').filter({ hasText: 'rápido um editado' }).waitFor({ timeout: 6000 });
      await itens.nth(1).locator('[data-acao="tirar"]').click();
      await p.waitForFunction(() => document.querySelectorAll('#conversa .fila .fila-item').length === 2, null, { timeout: 6000 });
      const ordem = await p.locator('#conversa .fila .fila-item .txt').allInnerTexts();
      v.ok(/rápido um editado/.test(ordem[0]) && /rápido três/.test(ordem[1]), `ordem mantida: ${ordem.join(' | ')}`);
      await p.locator('#conversa [data-acao="parar"]').click();
      await p.locator('#conversa .fila.parada').waitFor({ timeout: 8000 });
      await p.locator('#conversa .divisor-turno').filter({ hasText: /cancelado/i }).first().waitFor({ timeout: 8000 });
      v.ok(/Fila parada/.test(await p.locator('#conversa .fila-cab').innerText()), 'fila parada depois de parar');
      await p.locator('#conversa [data-acao="soltar"]').click();
      await p.locator('#conversa .balao').filter({ hasText: 'rápido um editado' }).waitFor({ timeout: 10000 });
      await p.locator('#conversa .balao').filter({ hasText: 'rápido três' }).waitFor({ timeout: 15000 });
      const baloes = await p.locator('#conversa .balao').allInnerTexts();
      const i1 = baloes.findIndex((b) => /rápido um editado/.test(b));
      const i3 = baloes.findIndex((b) => /rápido três/.test(b));
      v.ok(i1 >= 0 && i3 > i1, 'soltar retoma na ordem');
      v.ok(!baloes.some((b) => /rápido dois/.test(b)), 'item tirado não rodou');
      await adm.conferir(v, 'fila');
    });

    // 7. matriz (antes de sair, com a sessão aberta)
    await rel.passo(7, 'matriz de 6 tamanhos × claro/escuro: CSP, console, rede, rolagem, toque e letra', async (v, det) => {
      const tamanhos = [[360, 740], [390, 844], [430, 932], [1024, 768], [1280, 800], [1440, 900]];
      det.casos = [];
      for (const [w, hgt] of tamanhos) {
        for (const tema of ['claro', 'escuro']) {
          const rot = `${w}x${hgt}-${tema}`;
          const x = await contexto({ largura: w, altura: hgt, tema, aceitar: ACEITOS_LOGIN });
          try {
            // Entrar pelo próprio navegador (fetch na mesma origem): o cookie
            // (__Host- com TLS) fica no contexto como o navegador o guarda.
            await x.page.goto('/');
            await formConta(x.page).waitFor({ timeout: 10000 });
            const st = await x.page.evaluate(async (c) => (await fetch('/api/v1/sessao-web/entrar', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(c) })).status, { pessoa: cfg.pessoaAdm, senha: cfg.senhaAdm });
            v.ok(st === 200, `${rot}: entrar ${st}`);
            await x.page.goto(estado.sessao ? `/sessoes/${estado.sessao}` : '/');
            await x.page.locator('#casca:not([hidden])').waitFor({ timeout: 10000 });
            if (estado.sessao) await x.page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 10000 }).catch(() => null);
            await esperar(300);
            const m = await x.page.evaluate(medirLayout, w < 720);
            await x.page.screenshot({ path: join(cfg.saida, `matriz-${rot}.png`), fullPage: false });
            det.casos.push({ caso: rot, ...m });
            v.ok(m.rolagem_lateral <= 0, `${rot}: rolagem lateral ${m.rolagem_lateral}px`);
            v.ok(m.menor_fonte >= 13, `${rot}: letra ${m.menor_fonte}px em ${m.fonte_el}`);
            if (w < 720) v.ok(m.alvos.length === 0, `${rot}: alvos < 40 px: ${m.alvos.join(', ')}`);
            await x.conferir(v, rot);
          } finally {
            await x.ctx.close();
          }
        }
      }
    });

    // 6. sair derruba as correntes do mesmo cookie (antes do passo 8 para fechar o contexto adm)
    await rel.passo(6, 'sair: /api/v1/fluxo e /v1/fluxo do mesmo cookie caem em até 1 s; reabrir dá 401', async (v) => {
      adm.obs.toleraSse = true;
      await sairDerrubaFluxos(cfg, v, estado.cookieAdm, async () => {
        await adm.page.locator('#bt-pessoa').click();
        await adm.page.locator('#bt-sair').click();
      });
      await adm.page.locator('#acesso:not([hidden])').waitFor({ timeout: 8000 });
      await adm.conferir(v, 'sair');
    });
    await adm.ctx.close().catch(() => null);

    // 8. medições no navegador (contexto isolado, sem outros contextos abertos)
    await rel.passo(8, 'medições: GET / p95 (50), bytes comprimidos da primeira carga e primeira pintura', async (v, det) => {
      await medirRede(cfg, v);
      const x = await contexto({ largura: 360, altura: 740, aceitar: ACEITOS_LOGIN });
      try {
        const cdp = await x.ctx.newCDPSession(x.page);
        await cdp.send('Network.enable');
        await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
        // C-33: primeira pintura em 360×740 com rede móvel simulada (≈ 3G rápido).
        await cdp.send('Network.emulateNetworkConditions', { offline: false, latency: 150, downloadThroughput: (1.6 * 1024 * 1024) / 8, uploadThroughput: (750 * 1024) / 8 });
        let bytes = 0;
        cdp.on('Network.loadingFinished', (e) => { bytes += e.encodedDataLength || 0; });
        await x.page.goto('/');
        await formConta(x.page).waitFor({ timeout: 10000 });
        await esperar(500);
        const pintura = await x.page.evaluate(() => Object.fromEntries(performance.getEntriesByType('paint').map((e) => [e.name, Math.round(e.startTime)])));
        det.navegador = { bytes_transferidos_primeira_carga: bytes, pintura_ms: pintura };
        v.ok(bytes > 0 && bytes <= 300 * 1024, `bytes transferidos ${bytes}`);
        v.ok(pintura['first-contentful-paint'] <= 800, `primeira pintura em 360×740 com rede móvel: ${JSON.stringify(pintura)} (≤ 0,8 s, C-33)`);
        await x.conferir(v, 'medições');
      } finally {
        await x.ctx.close();
      }
    });
  } finally {
    await adm.ctx.close().catch(() => null);
    await nav.close();
  }
}

async function semNavegador(cfg, rel) {
  await rel.passo(6, 'sair (sem navegador): /api/v1/fluxo e /v1/fluxo do mesmo cookie caem em até 1 s; reabrir dá 401', async (v) => {
    const e = await entrarApi(cfg, cfg.pessoaComum, cfg.senhaComum);
    v.ok(e.status === 200 && e.cookie, `entrar ${e.status}`);
    v.ok(/HttpOnly/i.test(e.setCookie) && /SameSite=Strict/i.test(e.setCookie), 'cookie HttpOnly; SameSite=Strict');
    await sairDerrubaFluxos(cfg, v, e.cookie, async () => {
      const r = await pedir(cfg, 'POST', '/api/v1/sessao-web/sair', { cab: { Cookie: e.cookie, Origin: cfg.alvo }, corpo: {} });
      v.ok(r.status === 200, `sair ${r.status}`);
    });
  });
  await rel.passo(8, 'medições (sem navegador): GET / p95 em 50 pedidos e bytes comprimidos da primeira carga', async (v) => {
    await medirRede(cfg, v);
  });
}

// ---------------------------------------------------------------- principal
async function principal() {
  const cfg = configurar();
  mkdirSync(cfg.saida, { recursive: true });
  const rel = new Relatorio(cfg);
  try {
    if (cfg.semNavegador) await semNavegador(cfg, rel);
    else await comNavegador(cfg, rel);
  } catch (e) {
    rel.passos.push({ passo: 0, nome: 'execução', ok: false, tempo_ms: 0, detalhe: {}, erro: String(e && e.message) });
    console.log(`FAIL execução — ${e && e.message}`);
  }
  const ok = rel.gravar();
  console.log(JSON.stringify({ ok, passos: rel.passos.map((p) => ({ passo: p.passo, ok: p.ok, tempo_ms: p.tempo_ms })), relatorio: join(cfg.saida, 'relatorio.json') }));
  process.exit(ok ? 0 : 1);
}

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) principal();
