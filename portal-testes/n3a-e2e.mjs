#!/usr/bin/env node
// N3-A · ponta a ponta no Chromium contra o servidor simulado estendido (n3a-servidor.mjs).
// Fluxos: Caixa (anexar/agendar/ditar operantes, paleta), conversa (pergunta estruturada,
// barra de contexto/limite/2º plano, CONV-24, paleta "/", Entrar já), Por ti (Dúvidas/Avisos/
// Envios), Espaços e PWA (SW versionado, manifesto, página offline). Matriz 360/390/430/1440 × claro/escuro:
// sem rolagem horizontal, 0 violações de CSP, 0 atributo style, alvos de toque >= 40 px no celular.
//
// Uso: node portal-testes/n3a-e2e.mjs [--saida /tmp/n3a-prints] [--larguras 360,390,430,1440]

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/n3a-prints';
const LARGURAS = (argDe('--larguras') || '360,390,430,1440').split(',').map(Number).filter((x) => x >= 320);
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* tenta require */ }
  return createRequire(import.meta.url)('playwright');
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const resultados = [];
let falhas = 0;
function conferir(ok, msg) {
  resultados.push({ ok: !!ok, msg });
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const { chromium } = await carregarPlaywright();
const sim = criarServidorN3a();
const alvo = await sim.escutar(0, '127.0.0.1');
const senha = sim.credenciais.senha;
const navegador = await chromium.launch({ args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'] });

async function contexto(largura, tema) {
  const altura = largura <= 430 ? 820 : 900;
  const ctx = await navegador.newContext({
    baseURL: alvo, viewport: { width: largura, height: altura }, colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: largura <= 430, isMobile: largura <= 430, permissions: ['microphone'],
  });
  const page = await ctx.newPage();
  const csp = [];
  await page.exposeFunction('__cspN3a', (v) => csp.push(v));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      try { window.__cspN3a({ diretiva: e.violatedDirective, bloqueado: e.blockedURI }); } catch { /* ignora */ }
    }, true);
  });
  const erros = [];
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  return { ctx, page, csp, erros };
}

async function entrar(page) {
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
}

async function evento(sessao, nome, dados) {
  const r = await fetch(`${alvo}/_sim/evento`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sessao, nome, dados }) });
  return r.ok;
}

async function medirTela(page, largura, rotulo) {
  const m = await page.evaluate(() => {
    const doc = document.documentElement;
    const transborda = doc.scrollWidth > window.innerWidth + 1;
    const comStyle = document.querySelectorAll('[style]').length;
    const pequenos = [];
    const sel = '.n3a-comp-ferr button, .n3a-perg-form button, .n3a-perg-op, .n3a-porti-sec button, .n3a-ditado button, .n3a-limite button, .n3a-esp button, .compor .botao';
    for (const el of document.querySelectorAll(sel)) {
      const r = el.getBoundingClientRect();
      if (!r.width || !r.height || el.closest('[hidden]')) continue;
      if (r.height < 39.5) pequenos.push(`${el.className || el.tagName}:${Math.round(r.height)}`);
    }
    return { transborda, comStyle, pequenos };
  });
  conferir(!m.transborda, `${rotulo}: sem rolagem horizontal`);
  conferir(m.comStyle === 0, `${rotulo}: 0 atributo style (C-8)`);
  if (largura <= 430) conferir(m.pequenos.length === 0, `${rotulo}: alvos de toque >= 40 px${m.pequenos.length ? ` (${m.pequenos.slice(0, 4).join(', ')})` : ''}`);
}

const print = (page, nome) => page.screenshot({ path: join(SAIDA, `${nome}.png`), fullPage: false });

// ---------------------------------------------------------------------------
// 1. Fluxos em desktop claro
// ---------------------------------------------------------------------------
let sessao = null;
{
  const { ctx, page, csp, erros } = await contexto(1440, 'claro');
  try {
    await entrar(page);
    // PWA: SW versionado (/ativos/<hex>/js/lazy/n3a-sw.js, escopo /) e manifesto; não existe /sw.js
    const html = await (await page.request.get('/', { headers: { Accept: 'text/html' } })).text();
    const vHex = (/\/ativos\/([0-9a-f]{12,64})\/js\/main\.js/.exec(html) || [])[1];
    conferir(!!vHex, `PWA: HTML cita /ativos/<hex>/ como o Rust (${vHex})`);
    const sw = await page.request.get(`/ativos/${vHex}/js/lazy/n3a-sw.js`);
    conferir(sw.status() === 200 && sw.headers()['service-worker-allowed'] === '/', 'PWA: SW versionado servido com Service-Worker-Allowed: /');
    conferir((await page.request.get(`/ativos/${vHex}/js/lazy/n3a-offline.js`)).headers()['service-worker-allowed'] === undefined, 'PWA: só o SW amplia o escopo');
    conferir((await page.request.get('/sw.js')).status() !== 200, 'PWA: /sw.js não existe (como no Rust)');
    const man = await page.request.get('/manifest.webmanifest');
    const mj = await man.json();
    conferir(mj.share_target && mj.share_target.method === 'POST' && mj.shortcuts.length === 3, 'PWA: manifesto com share_target e 3 atalhos');
    await esperar(1800);
    const reg = await page.evaluate(async () => {
      if (!('serviceWorker' in navigator)) return 'sem-suporte';
      const r = await navigator.serviceWorker.getRegistration('/');
      return r ? (r.active || r.installing || r.waiting ? 'registrado' : 'pendente') : 'nenhum';
    });
    conferir(reg === 'registrado' || reg === 'pendente', `PWA: service worker registrado (${reg})`);
    conferir((await page.request.get(`/ativos/v${vHex}/app.css`)).status() === 404, 'PWA: /ativos/v<hex>/ dá 404 como no Rust');
    const swInfo = await page.evaluate(async () => {
      const r = await navigator.serviceWorker.getRegistration('/');
      const w = r && (r.active || r.installing || r.waiting);
      return { url: w ? w.scriptURL : '', escopo: r ? r.scope : '', caches: await caches.keys() };
    });
    conferir(new URL(swInfo.url || 'http://x/').pathname === `/ativos/${vHex}/js/lazy/n3a-sw.js` && new URL(swInfo.escopo || 'http://x/x').pathname === '/', `PWA: SW registrado no caminho versionado com escopo / (${swInfo.url.replace(/^https?:\/\/[^/]+/, '')})`);
    await esperar(800);
    const casca = await page.evaluate(async (v) => {
      const c = await caches.open(`orq-casca-${v}`);
      return (await c.keys()).map((r) => new URL(r.url).pathname);
    }, vHex);
    conferir(casca.includes(`/ativos/${vHex}/app.css`) && casca.includes(`/ativos/${vHex}/js/lazy/n3a-offline.js`), `PWA: pré-cache da casca no caminho versionado (${casca.length} itens)`);

    // Caixa
    await page.goto('/caixa');
    await page.locator('#vista-caixa .compor-texto').waitFor();
    const anexarOk = await page.locator('#vista-caixa [data-acao="anexar"]').isEnabled();
    const agendarOk = await page.locator('#vista-caixa [data-acao="agendar"]').isEnabled();
    conferir(anexarOk && agendarOk, 'Caixa: Anexar e Agendar operantes (W-83)');
    await page.locator('#vista-caixa .compor-texto').click();
    await page.locator('#vista-caixa .compor-texto').fill('/re');
    await page.locator('#caixa-paleta:not([hidden])').waitFor({ timeout: 5000 }).catch(() => null);
    conferir(await page.locator('#caixa-paleta:not([hidden])').count() === 1, 'Caixa: paleta "/" abre');
    await print(page, '01-caixa-paleta-1440-claro');
    await page.keyboard.press('Escape');
    await page.locator('#vista-caixa .compor-texto').fill('');
    const btDitar = page.locator('#vista-caixa [data-acao="ditar"]');
    conferir(await btDitar.count() === 1, 'Caixa: botão Ditar presente');

    // WIRE-2b: anexo por upload resumível (fatia repetida → 409 offset_atual) e miniatura pela mídia
    await fetch(`${alvo}/_n3a/falhas`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ patch: ['repetida'] }) });
    const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');
    const [escolha] = await Promise.all([
      page.waitForEvent('filechooser', { timeout: 8000 }).catch(() => null),
      page.locator('#vista-caixa [data-acao="anexar"]').click(),
    ]);
    if (escolha) await escolha.setFiles([{ name: 'foto.png', mimeType: 'image/png', buffer: png }, { name: 'nota.svg', mimeType: 'image/svg+xml', buffer: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>') }]);
    await page.locator('#vista-caixa .n3a-anexo[data-estado="pronto"] img.n3a-anexo-mini').first().waitFor({ timeout: 10000 }).catch(() => null);
    conferir(await page.locator('#vista-caixa .n3a-anexo[data-estado="pronto"]').count() === 2, 'Caixa: 2 anexos prontos (upload com fatia repetida retomado do offset_atual)');
    conferir(await page.locator('#vista-caixa img.n3a-anexo-mini').count() === 1, 'Caixa: miniatura só da imagem, via GET /api/v1/midias/{id} (svg não vira prévia)');
    const regUp = (await (await fetch(`${alvo}/_n3a/registro`)).json()).registro;
    conferir(regUp.some((r) => r.metodo === 'GET' && /^\/api\/v1\/midias\/[0-9a-f]{32}$/.test(r.caminho)), 'Caixa: mídia lida pela rota do contrato');
    await print(page, '01b-caixa-anexos-1440-claro');
    for (const b of await page.locator('#vista-caixa .n3a-anexo button').all()) await b.click().catch(() => null);

    // sessão do simulado
    const lista = await page.request.get('/api/v1/sessoes');
    const lj = await lista.json();
    const ss = (lj.sessoes || lj.itens || []).filter((s) => s.estado !== 'fechada');
    sessao = ss[0] && ss[0].sessao;
    conferir(!!sessao, `há sessão aberta no simulado (${sessao})`);
    if (sessao) {
      const s = sim.mundo.sessoes.get(sessao);
      if (s && s.anuncio) s.anuncio.prioridades_envio = ['normal', 'entrar_ja'];
      await page.goto(`/sessoes/${sessao}`);
      const ta = page.locator('.compositor .comp-texto:visible').first();
      await ta.waitFor({ timeout: 10000 });
      await ta.click();
      await page.locator('.n3a-comp-ferr').first().waitFor({ timeout: 5000 });
      conferir(await page.locator('.n3a-comp-ferr [data-acao="ditar"]').count() >= 1, 'Conversa: Ditar e Agendar na linha de ferramentas');

      // paleta /
      await ta.fill('/');
      await esperar(400);
      conferir(await page.locator('.compositor .comandos-menu:not([hidden])').count() >= 1, 'Conversa: paleta "/" abre');
      await print(page, '02-conversa-paleta-1440-claro');
      await page.keyboard.press('Escape');
      await ta.fill('olha @');
      await esperar(600);
      const opsArroba = await page.locator('.compositor .comandos-menu:not([hidden]) [role="option"]').allTextContents();
      conferir(opsArroba.some((t) => t.includes('@docs/')) && opsArroba.some((t) => t.includes('@revisor')), `Conversa: paleta "@" lista a raiz da área e agentes (${opsArroba.length})`);
      conferir(!opsArroba.some((t) => t.includes('.env')), 'Conversa: paleta "@" não oferece arquivo trancado');
      await ta.fill('olha @guia');
      await esperar(900);
      const opsBusca = await page.locator('.compositor .comandos-menu:not([hidden]) [role="option"]').allTextContents();
      conferir(opsBusca.some((t) => t.includes('@docs/guia.md')), `Conversa: paleta "@guia" busca na área por arquivos/buscar (${opsBusca.length})`);
      await print(page, '02b-conversa-arroba-1440-claro');
      await page.keyboard.press('Escape');
      await ta.fill('');

      // pergunta estruturada
      await evento(sessao, 'pergunta.pedida', { pergunta: 'p-e2e', titulo: 'Qual banco usar?', descricao: 'Escolha um para a prova.', tipo: 'escolha_unica', opcoes: [{ id: 'pg', rotulo: 'Postgres', descricao: 'Servidor' }, { id: 'sq', rotulo: 'SQLite', descricao: 'Arquivo local' }], obrigatoria: true });
      await page.locator('.n3a-perg').first().waitFor({ timeout: 8000 });
      await print(page, '03-conversa-pergunta-1440-claro');
      await page.locator('.n3a-perg .n3a-perg-op').nth(1).click();
      await page.locator('.n3a-perg [data-acao="perg-responder"]').first().click();
      await page.locator('.n3a-perg[data-situacao]').waitFor({ timeout: 8000 }).catch(() => null);
      const reg2 = (await (await fetch(`${alvo}/_n3a/registro`)).json()).registro;
      conferir(reg2.some((r) => r.caminho === `/api/v1/sessoes/${sessao}/perguntas/p-e2e/responder`), 'Conversa: pergunta respondida pela rota responder');
      conferir(await page.locator('.n3a-perg[data-situacao]').count() === 1, 'Conversa: cartão fecha com pergunta.respondida (sem duplicar)');

      // barra: uso/limite/2º plano
      await evento(sessao, 'uso', { contexto_usado: 170000, janela: 200000 });
      await evento(sessao, 'turno.fim', { motivo: 'fim', tokens: { entrada: 1000, saida: 200, cache_lida: 150000, cache_gravada: 2000 } });
      await evento(sessao, 'limite', { perfil: 'c-pessoal', tipo: 'limitado_5h', uso_pct: 100, volta_em: new Date(Date.now() + 3600e3).toISOString() });
      await evento(sessao, 'sessao.segundo_plano', { ativo: true, teto_s: 900, iniciado_em: new Date().toISOString(), expira_em: new Date(Date.now() + 900e3).toISOString(), motivo: 'build longo', origem: 'agente', processos: [{ id: 'pr1', comando: 'npm run build', iniciado_em: new Date().toISOString() }] });
      await esperar(700);
      conferir(await page.locator('.n3a-barra:visible').count() >= 1, 'Conversa: barra de contexto/limite/2º plano visível');
      conferir(await page.locator('.n3a-ctx.alerta').count() >= 1, 'Conversa: contexto >= 80% em alerta');
      conferir(await page.locator('.n3a-limite [data-acao="limite-aguardar"]').count() >= 1, 'Conversa: limite com Aguardar retomada (e Trocar conta quando pode)');
      conferir(await page.locator('.n3a-2plano').count() >= 1, 'Conversa: 2º plano com processos');
      await print(page, '04-conversa-barra-1440-claro');

      // CONV-24
      await ta.fill('use a chave sk-ant-api03-' + 'x'.repeat(40) + ' no deploy');
      await page.locator('.compositor [data-acao="enviar"]:visible').first().click();
      const dlg = page.locator('dialog[open]');
      await dlg.first().waitFor({ timeout: 5000 }).catch(() => null);
      conferir(await dlg.count() >= 1, 'CONV-24: segredo no texto abre o diálogo antes de enviar');
      await print(page, '05-conversa-conv24-1440-claro');
      const envios = (await (await fetch(`${alvo}/_n3a/registro`)).json()).registro.filter((r) => /\/mensagens$/.test(r.caminho));
      conferir(envios.length === 0, 'CONV-24: nada saiu antes da decisão');
      await page.keyboard.press('Escape');
      await ta.fill('');

      // envio normal com origem_entrada e visto_ate_evento_id
      await ta.fill('mensagem de teste N3-A');
      await page.locator('.compositor [data-acao="enviar"]:visible').first().click();
      await esperar(800);
      const env = (await (await fetch(`${alvo}/_n3a/registro`)).json()).registro.filter((r) => /\/mensagens$/.test(r.caminho)).pop();
      conferir(env && env.corpo && env.corpo.origem_entrada === 'app', `Envio leva origem_entrada=app (${env && env.corpo && env.corpo.origem_entrada})`);
    }

    // Por ti
    await page.goto('/por-ti');
    await page.locator('#vista-porti').waitFor();
    await esperar(800);
    const tabEnvios = page.locator('#vista-porti [data-subvista="envios"]');
    await tabEnvios.waitFor({ timeout: 10000 }).catch(() => null);
    conferir(await tabEnvios.count() === 1, 'Por ti: sub-aba Envios');
    await tabEnvios.click();
    await page.locator('.n3a-envio').first().waitFor({ timeout: 5000 }).catch(() => null);
    conferir(await page.locator('.n3a-envio').count() >= 1, 'Por ti: envio pendente listado');
    await print(page, '06-porti-envios-1440-claro');
    await page.locator('[data-acao="envio-confirmar"]').first().click();
    conferir(await page.locator('.n3a-envio-confirma:not([hidden])').count() === 1, 'Por ti: envio pede o 2º passo');
    sim.n3a.estado.envios[0].previa = 'Texto NOVO: pedido 1234 adiado para segunda.';
    sim.n3a.estado.envios[0].destino = 'outro@exemplo.invalid';
    await fetch(`${alvo}/_sim/evento`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ nome: 'por_ti.envio', dados: { envio: 'e1' }, global: true }) });
    await page.locator('.n3a-envio-previa', { hasText: 'Texto NOVO' }).waitFor({ timeout: 15000 }).catch(() => null);
    conferir(await page.locator('.n3a-envio-previa', { hasText: 'Texto NOVO' }).count() === 1, 'Por ti: envio alterado no servidor refaz o cartão com a prévia nova');
    conferir(await page.locator('.n3a-envio-confirma:not([hidden])').count() === 0, 'Por ti: mudança volta ao 1º passo (não confirma conteúdo velho)');
    await page.locator('#vista-porti [data-subvista="avisos"]').click().catch(() => null);
    await page.locator('[data-acao="aviso-lido"]').first().waitFor({ timeout: 5000 }).catch(() => null);
    await page.locator('[data-acao="aviso-lido"]').first().click();
    await esperar(600);
    const regAv = (await (await fetch(`${alvo}/_n3a/registro`)).json()).registro;
    conferir(regAv.some((r) => r.caminho === '/api/v1/por-ti/avisos/marcar-lidos' && r.corpo && Array.isArray(r.corpo.ids)), 'Por ti: marcar lido pela rota do CADERNO-6 (marcar-lidos)');
    await print(page, '07-porti-avisos-1440-claro');

    // WIRE-2a: leituras do que a tela mostrou, push com ligado:true, preferências e delta na volta da rede
    const regLe = (await (await fetch(`${alvo}/_n3a/registro`)).json()).registro;
    const lidos = regLe.filter((r) => r.caminho === '/api/v1/leituras' && r.corpo && ['duvida', 'entrega', 'permissao'].includes(r.corpo.recurso_tipo));
    conferir(lidos.length >= 1 && lidos.every((r) => /^g1:\d+$/.test(r.corpo.lido_ate)), `Por ti: o que ficou visível vira leitura com lido_ate g1:<n> (${lidos.map((r) => r.corpo.recurso_tipo).join(',')})`);
    await page.locator('[data-acao="push"]').first().waitFor({ timeout: 5000 }).catch(() => null);
    conferir(await page.locator('[data-acao="push"]').count() === 1, 'Por ti: push oferecido com vapid ligado:true');
    await page.locator('[data-acao="push-preferencias"]').click();
    await page.locator('dialog.n3a-prefs').waitFor({ timeout: 5000 }).catch(() => null);
    conferir(await page.locator('dialog.n3a-prefs select[data-pref="fuso_iana"] option').count() >= 17, 'Por ti: preferências com a lista fechada de fusos');
    await print(page, '07b-porti-preferencias-1440-claro');
    await page.locator('dialog.n3a-prefs input[data-pref="aviso"]').uncheck();
    await page.locator('dialog.n3a-prefs input[data-pref="silencio_inicio_min"]').fill('22:00');
    await page.locator('[data-acao="push-preferencias-salvar"]').click();
    await esperar(600);
    conferir(await page.locator('dialog.n3a-prefs .alerta:not([hidden])').count() === 1, 'Por ti: silêncio só com o começo é recusado na tela');
    await page.locator('dialog.n3a-prefs input[data-pref="silencio_fim_min"]').fill('07:00');
    await page.locator('[data-acao="push-preferencias-salvar"]').click();
    await esperar(600);
    const pr = sim.n3a.estado.preferencias;
    conferir(pr && pr.aviso === false && pr.silencio_inicio_min === 1320 && pr.silencio_fim_min === 420, `Por ti: PUT /push/preferencias gravou (${JSON.stringify(pr)})`);
    await fetch(`${alvo}/_n3a/falhas`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ vapidLigado: false }) });
    await page.reload();
    await page.locator('#vista-porti [data-subvista="avisos"]').click().catch(() => null);
    await esperar(1200);
    conferir(await page.locator('[data-acao="push"]').count() === 0, 'Por ti: vapid ligado:false não oferece push');
    await fetch(`${alvo}/_n3a/falhas`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ vapidLigado: true }) });
    const antesDelta = (await (await fetch(`${alvo}/_n3a/registro`)).json()).registro.length;
    await ctx.setOffline(true);
    await esperar(400);
    await ctx.setOffline(false);
    await esperar(1500);
    const regDelta = (await (await fetch(`${alvo}/_n3a/registro`)).json()).registro.slice(antesDelta);
    conferir(regDelta.some((r) => r.metodo === 'GET' && r.caminho === '/api/v1/sincronizar/delta'), 'PWA: de volta à rede, catch-up por GET /api/v1/sincronizar/delta');
    const recusados = (await (await fetch(`${alvo}/_n3a/registro`)).json()).registro.filter((r) => r.recusado);
    conferir(recusados.length === 0, `contrato: nenhuma mutação das telas recusada pelo esquema${recusados.length ? ` (${JSON.stringify(recusados.slice(0, 2))})` : ''}`);

    // Share Target recusado pelo SW: aviso em vez de Caixa calada
    await page.goto('/caixa?compartilhado=grande');
    await page.locator('text=O compartilhamento não entrou').first().waitFor({ timeout: 8000 }).catch(() => null);
    conferir(await page.locator('text=O compartilhamento não entrou').count() >= 1, 'Caixa: compartilhado=grande mostra aviso');
    conferir(new URL(page.url()).search === '', 'Caixa: marca do compartilhamento sai da URL');

    conferir(csp.length === 0, `desktop: 0 violações de CSP${csp.length ? ` (${JSON.stringify(csp.slice(0, 3))})` : ''}`);
    conferir(erros.length === 0, `desktop: 0 erros de página${erros.length ? ` (${erros.slice(0, 3).join(' | ')})` : ''}`);
  } finally {
    await ctx.close();
  }
}

// ---------------------------------------------------------------------------
// 2. Matriz de larguras × tema
// ---------------------------------------------------------------------------
for (const largura of LARGURAS) {
  for (const tema of ['claro', 'escuro']) {
    const { ctx, page, csp, erros } = await contexto(largura, tema);
    const r = `${largura}-${tema}`;
    try {
      await entrar(page);
      await page.goto('/caixa');
      await page.locator('#vista-caixa .compor-texto').waitFor();
      await page.locator('#vista-caixa .compor-texto').click();
      await esperar(500);
      await medirTela(page, largura, `Caixa ${r}`);
      await print(page, `m-caixa-${r}`);
      if (sessao) {
        await page.goto(`/sessoes/${sessao}`);
        const ta = page.locator('.compositor .comp-texto:visible').first();
        await ta.waitFor({ timeout: 10000 });
        await ta.click();
        await evento(sessao, 'pergunta.pedida', { pergunta: `p-${r}`, titulo: 'Seguir com qual plano?', tipo: 'escolha_multipla', opcoes: [{ id: 'a', rotulo: 'Plano A, mais curto' }, { id: 'b', rotulo: 'Plano B, com testes' }, { id: 'c', rotulo: 'Plano C' }], obrigatoria: false });
        await page.locator(`.n3a-perg`).last().waitFor({ timeout: 8000 }).catch(() => null);
        await page.locator('.n3a-perg').last().scrollIntoViewIfNeeded().catch(() => null);
        await esperar(400);
        await medirTela(page, largura, `Conversa ${r}`);
        await print(page, `m-conversa-${r}`);
      }
      await page.goto('/por-ti');
      await page.locator('#vista-porti').waitFor();
      await page.locator('#vista-porti [data-subvista="envios"]').waitFor({ timeout: 10000 }).catch(() => null);
      conferir(await page.locator('#vista-porti [data-subvista="envios"]').count() === 1, `Por ti ${r}: sub-aba Envios`);
      await page.locator('#vista-porti [data-subvista="envios"]').click().catch(() => null);
      await page.locator('.n3a-envio').first().waitFor({ timeout: 5000 }).catch(() => null);
      await esperar(400);
      await medirTela(page, largura, `Por ti ${r}`);
      await print(page, `m-porti-${r}`);
      conferir(csp.length === 0, `${r}: 0 violações de CSP${csp.length ? ` (${JSON.stringify(csp.slice(0, 2))})` : ''}`);
      conferir(erros.length === 0, `${r}: 0 erros de página${erros.length ? ` (${erros.slice(0, 2).join(' | ')})` : ''}`);
    } finally {
      await ctx.close();
    }
  }
}

// ---------------------------------------------------------------------------
// 3. Página offline (sem rede, pelo service worker)
// ---------------------------------------------------------------------------
{
  const { ctx, page, csp } = await contexto(390, 'claro');
  try {
    await entrar(page);
    await page.evaluate(() => navigator.serviceWorker && navigator.serviceWorker.ready);
    await page.reload();
    await esperar(600);
    await ctx.setOffline(true);
    const resp = await page.goto('/conversas').catch(() => null);
    const off = await page.locator('main.n3a-offline').count();
    conferir(off === 1, `PWA: navegação sem rede mostra a página offline (status ${resp && resp.status()})`);
    await esperar(1500);
    const offInfo = await page.evaluate(() => ({
      folhas: document.styleSheets.length,
      fundo: getComputedStyle(document.body).display,
      estado: (document.getElementById('off-estado') || {}).textContent || '',
    }));
    conferir(offInfo.folhas >= 2 && offInfo.fundo === 'grid', `PWA: página offline com estilo do pré-cache (${offInfo.folhas} folhas, body ${offInfo.fundo})`);
    conferir(/Nova tentativa em \d+ s/.test(offInfo.estado), `PWA: página offline conta a nova tentativa (${offInfo.estado})`);
    // Aparência (padrão Grade): config.css do pré-cache e a escolha guardada copiada (lista fechada).
    const corPadrao = await page.evaluate(() => ({
      link: !!document.querySelector('link[href$="/css/lazy/config.css"]'),
      marca: getComputedStyle(document.documentElement).getPropertyValue('--marca').trim(),
      tema: document.documentElement.dataset.tema,
    }));
    conferir(corPadrao.link && /268\)$/.test(corPadrao.marca) && corPadrao.tema === 'claro', `PWA: página offline na Grade padrão (${JSON.stringify(corPadrao)})`);
    await print(page, 'm-offline-390-claro');
    await page.evaluate(() => {
      localStorage.setItem('portal.tema', 'escuro');
      localStorage.setItem('portal.aparencia', JSON.stringify({ paleta: 'grade', matiz: 30, cantos: 'retos', texto: 'grande', tema: 'claro', foo: 'x' }));
    });
    await page.goto('/conversas').catch(() => null);
    await page.locator('main.n3a-offline').waitFor();
    const corGuardada = await page.evaluate(() => ({
      ds: { ...document.documentElement.dataset },
      marca: getComputedStyle(document.documentElement).getPropertyValue('--marca').trim(),
    }));
    conferir(corGuardada.ds.tema === 'escuro' && corGuardada.ds.matiz === '30' && corGuardada.ds.cantos === 'retos' && !('foo' in corGuardada.ds) && /30\)$/.test(corGuardada.marca),
      `PWA: página offline com a Aparência guardada, só as 4 chaves (${JSON.stringify(corGuardada)})`);
    await print(page, 'm-offline-390-aparencia-escuro');
    await page.evaluate(() => { localStorage.removeItem('portal.aparencia'); localStorage.removeItem('portal.tema'); });
    await ctx.setOffline(false);
    conferir(csp.length === 0, 'offline: 0 violações de CSP');
  } finally {
    await ctx.close();
  }
}

await navegador.close();
await sim.fechar();
writeFileSync(join(SAIDA, 'resultado.json'), JSON.stringify({ total: resultados.length, falhas, resultados }, null, 2));
process.stdout.write(`\nN3-A e2e: ${resultados.length - falhas}/${resultados.length} ok; prints em ${SAIDA}\n`);
process.exit(falhas ? 1 : 0);
