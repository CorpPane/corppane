#!/usr/bin/env node
// Bateria Playwright N4 (TW-34..TW-40 sem Subir, TW-58..TW-61) contra o servidor simulado,
// com as rotas N4 que ele ainda não tem atendidas por n4t-mundo.mjs (page.route).
// Passkey de Nível 3 por autenticador virtual do Chromium (CDP WebAuthn), em http://localhost.
//
// Uso: node portal-testes/n4t-playwright.mjs --saida /tmp/n4t-relatorio [--prints /tmp/n4t-prints] [--so TW-38,TW-59]

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { generateKeyPairSync } from 'node:crypto';
import { criarServidor } from './servidor-simulado/servidor.mjs';
import { MundoN4, PERFIS, ehRotaN4 } from './n4t-mundo.mjs';
import { medirModulosLazy, auditar } from './medir.mjs';

const argv = process.argv.slice(2);
const arg = (n, p) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : p; };
const SAIDA = arg('--saida', '/tmp/n4t-relatorio');
const PRINTS = arg('--prints', '/tmp/n4t-prints');
const SO = (arg('--so', '') || '').split(',').map((x) => x.trim()).filter(Boolean);
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const CRED_ID = 'cred-teste-n4t';
let paginaAtual = null; // print da tela quando um passo falha

async function carregarPlaywright() {
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright'].filter(Boolean)) {
    try { const m = await import(nome); if (m.chromium) return m; } catch { /* próximo */ }
  }
  const req = createRequire(import.meta.url);
  for (const nome of ['playwright', 'playwright-core']) {
    try { const m = req(nome); if (m && m.chromium) return m; } catch { /* próximo */ }
  }
  throw new Error('Playwright não encontrado.');
}

class Relatorio {
  constructor() { this.passos = []; }
  async passo(id, nome, fn) {
    const grupo = id.split('.')[0];
    if (SO.length && !SO.includes(grupo) && !SO.includes(id)) return;
    const t = Date.now();
    const det = { verificacoes: [] };
    const v = {
      ok: (c, msg) => { det.verificacoes.push({ ok: !!c, msg }); if (!c) throw new Error(msg); },
      nota: (k, x) => { det[k] = x; },
    };
    let erro = null;
    try { await fn(v, det); } catch (e) {
      erro = String(e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : e);
      if (paginaAtual) await paginaAtual.screenshot({ path: join(PRINTS, `falha-${id}.png`) }).catch(() => {});
    }
    const r = { passo: id, nome, ok: !erro, tempo_ms: Date.now() - t, verificacoes: det.verificacoes.length, detalhe: det, erro };
    this.passos.push(r);
    console.log(`${r.ok ? 'PASS' : 'FAIL'} ${id} ${nome} (${r.verificacoes} verificações, ${r.tempo_ms} ms)${erro ? ` — ${erro}` : ''}`);
  }
  gravar() {
    mkdirSync(SAIDA, { recursive: true });
    const ok = this.passos.every((p) => p.ok);
    const total = this.passos.reduce((a, p) => a + p.verificacoes, 0);
    writeFileSync(join(SAIDA, 'relatorio.json'), JSON.stringify({ ok, passos: this.passos }, null, 2));
    console.log(`\nresumo: ${this.passos.filter((p) => p.ok).length}/${this.passos.length} passos ok, ${total} verificações → ${join(SAIDA, 'relatorio.json')}`);
    return ok;
  }
}

/** Medição de layout na página: overflow horizontal, alvos de toque e texto vazado. */
function medirPagina(minAlvo) {
  const de = document.documentElement;
  const visivel = (el) => {
    if (el.checkVisibility && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const b = el.getBoundingClientRect();
    return b.width > 0 && b.height > 0;
  };
  const pequenos = [];
  const raiz = document.querySelector('.vista:not([hidden])') || document.body;
  const alvos = [...raiz.querySelectorAll('button, a[href], select, input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="range"]), [role="switch"], [role="radio"]')]
    .filter((el) => visivel(el) && !el.closest('dialog'));
  for (const el of alvos) {
    const b = el.getBoundingClientRect();
    if (b.height < minAlvo - 0.5 || b.width < minAlvo - 0.5) pequenos.push(`${el.tagName.toLowerCase()}${el.dataset.acao ? `[${el.dataset.acao}]` : ''}:${Math.round(b.width)}×${Math.round(b.height)}px "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 30)}"`);
  }
  const texto = raiz.innerText || '';
  // Quem passa da borda (o mais fundo), para a falha de overflow dizer onde olhar.
  let culpado = '';
  if (de.scrollWidth > de.clientWidth) {
    const fora = [...raiz.querySelectorAll('*')].filter((el) => visivel(el) && el.getBoundingClientRect().right > de.clientWidth + 0.5);
    const fundo = fora.filter((el) => !fora.some((x) => x !== el && el.contains(x)));
    culpado = fundo.slice(0, 3).map((el) => `${el.tagName.toLowerCase()}${el.className && typeof el.className === 'string' ? `.${el.className.trim().split(/\s+/).join('.')}` : ''}→${Math.round(el.getBoundingClientRect().right)}`).join(', ');
  }
  return {
    culpado,
    overflow: de.scrollWidth - de.clientWidth,
    alvos: alvos.length,
    pequenos: pequenos.slice(0, 12),
    vazado: /\bundefined\b|\[object Object\]|\bNaN\b/.test(texto) ? texto.match(/.{0,30}(undefined|\[object Object\]|NaN).{0,30}/)[0] : null,
  };
}

async function principal() {
  const pw = await carregarPlaywright();
  const sim = criarServidor();
  const alvoIp = await sim.escutar(0, '127.0.0.1');
  const porta = new URL(alvoIp).port;
  const ALVO = `http://localhost:${porta}`; // WebAuthn não aceita IP como rp_id
  const rb = await fetch(`${alvoIp}/_sim/credenciais`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ pessoa: 'bia' }) });
  const bia = await rb.json();
  const cred = { ana: sim.credenciais.senha, bia: bia.senha };
  const mundo = new MundoN4({ credencialId: CRED_ID, rpId: 'localhost' });
  const chavePriv = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  const nav = await pw.chromium.launch(lanc);
  const rel = new Relatorio();
  mkdirSync(PRINTS, { recursive: true });

  async function contexto({ largura = 1440, altura = 900, tema = 'light' } = {}) {
    const ctx = await nav.newContext({ baseURL: ALVO, viewport: { width: largura, height: altura }, colorScheme: tema, hasTouch: largura < 600, isMobile: false });
    const obs = { csp: [], erros: [], pedidos: [] };
    await ctx.exposeBinding('__cspNode', (_s, x) => obs.csp.push(x));
    await ctx.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => { try { window.__cspNode({ diretiva: e.violatedDirective, bloqueado: e.blockedURI, amostra: e.sample }); } catch { /* sem ponte */ } }, true);
    });
    await ctx.route('**/api/v1/**', async (route) => {
      const req = route.request();
      const u = new URL(req.url());
      if (u.pathname === '/api/v1/sessao-web/atual' && req.method() === 'GET') {
        const r = await route.fetch();
        let j = null;
        try { j = await r.json(); } catch { /* não é JSON */ }
        if (j && j.autenticado) Object.assign(j, PERFIS[mundo.perfil]);
        return route.fulfill({ response: r, json: j || undefined });
      }
      // Pessoas › Projetos: a lista de áreas vem do servidor simulado e o mundo junta os membros,
      // como o Rust faz para administrador.
      if (u.pathname === '/api/v1/areas' && req.method() === 'GET') {
        const r = await route.fetch();
        let j = null;
        try { j = await r.json(); } catch { /* não é JSON */ }
        obs.pedidos.push({ metodo: 'GET', caminho: u.pathname, corpo: {}, busca: u.search });
        return route.fulfill({ response: r, json: j ? mundo.complementarAreas(j) : undefined });
      }
      // Releitura da área antes de gravar os projetos (detalhe_area): os membros moram no mundo.
      const mArea = /^\/api\/v1\/areas\/([^/]+)$/.exec(u.pathname);
      if (mArea && req.method() === 'GET') {
        obs.pedidos.push({ metodo: 'GET', caminho: u.pathname, corpo: {} });
        const r = mundo.detalheArea(decodeURIComponent(mArea[1]));
        return route.fulfill({ status: r.status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, body: JSON.stringify(r.json) });
      }
      if (!ehRotaN4(u.pathname, req.method())) return route.continue();
      let corpo = {};
      try { corpo = req.postDataJSON() || {}; } catch { corpo = {}; }
      obs.pedidos.push({ metodo: req.method(), caminho: u.pathname, corpo, idem: req.headers()['idempotency-key'] || null });
      const r = mundo.responderN4({ metodo: req.method(), caminho: u.pathname, busca: u.search.slice(1), corpo });
      if (!r) return route.continue();
      if (r.sse !== undefined) return route.fulfill({ status: r.status, headers: { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' }, body: r.sse });
      return route.fulfill({ status: r.status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }, body: JSON.stringify(r.json) });
    });
    const page = await ctx.newPage();
    paginaAtual = page;
    page.setDefaultTimeout(12000);
    page.on('pageerror', (e) => obs.erros.push(String(e && e.message)));
    const cdp = await ctx.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
    await cdp.send('WebAuthn.addCredential', { authenticatorId, credential: { credentialId: Buffer.from(CRED_ID).toString('base64'), isResidentCredential: false, rpId: 'localhost', privateKey: chavePriv, signCount: 0 } });
    return { ctx, page, obs };
  }

  async function entrar(page, pessoa) {
    await page.goto('/');
    const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
    await form.waitFor({ timeout: 15000 });
    await form.locator('input[name="pessoa"]').fill(pessoa);
    await form.locator('input[name="senha"]').fill(cred[pessoa]);
    await form.locator('button[type="submit"]').click();
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  }

  async function ir(page, caminho, seletor) {
    await page.goto(caminho);
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
    if (seletor) await page.locator(seletor).first().waitFor({ timeout: 12000 });
  }

  /** Confirma o desafio aberto (Passkey por padrão; senha+código no titular quando pedido). */
  let nDesafio = 0;
  async function confirmarDesafio(page, { senha } = {}) {
    const aberto = page.locator('dialog[open]:not([data-teste-desafio])').filter({ has: page.locator('[data-acao="desafio-cancelar"]') }).last();
    await aberto.waitFor();
    // Marca este diálogo: se a tela abrir outro desafio logo depois (desafio vencido), a espera não troca de alvo.
    const marca = String(++nDesafio);
    await aberto.evaluate((el, m) => el.setAttribute('data-teste-desafio', m), marca);
    const dlg = page.locator(`dialog[data-teste-desafio="${marca}"]`);
    // WIRE-1b-a: o diálogo oferece só os `metodos_aceitos` do GET do desafio (o mundo nasce com o aparelho
    // desligado: Nível 3 = passkey; titular = passkey + senha_totp).
    const metodos = String(await dlg.getAttribute('data-metodos') || '').split(' ');
    const nivel3 = await dlg.locator('[data-acao="desafio-senha"]').count() === 0;
    if (!metodos.includes('passkey') || metodos.includes('aparelho') || (senha && !metodos.includes('senha_totp')) || (nivel3 && metodos.includes('senha_totp'))) {
      throw new Error(`desafio ${marca}: métodos oferecidos fora do metodos_aceitos do mundo (${metodos.join(',')})`);
    }
    if (senha) {
      await dlg.locator('input[name="senha-atual"]').fill(senha);
      await dlg.locator('input[name="codigo-totp"]').fill('123456');
      await dlg.locator('[data-acao="desafio-senha"]').click();
    } else {
      await dlg.locator('[data-acao="desafio-passkey"]').click();
    }
    await dlg.waitFor({ state: 'detached', timeout: 12000 });
  }

  const ultimo = (obs, re, metodo) => [...obs.pedidos].reverse().find((p) => re.test(p.caminho) && (!metodo || p.metodo === metodo));
  /** Ação fora de onda (ROTAS §1): botão na tela, desabilitado, com o motivo curto e sem pedido à API. */
  // Motivo esperado por ação: esperando o ajudante, fora desta onda ou o padrão (esperando contrato).
  const MOTIVOS_ONDA = {
    // Leo: rota existe e dá 501 (o efeito é do ajudante ou do serviço de cópias).
    pessoa_perfil: 'Depende do ajudante do sistema, que não está ligado neste servidor.',
    app_publicar: 'Depende do ajudante do sistema, que não está ligado neste servidor.', app_apagar: 'Depende do ajudante do sistema, que não está ligado neste servidor.', app_chave_gravar: 'Depende do ajudante do sistema, que não está ligado neste servidor.', app_chave_remover: 'Depende do ajudante do sistema, que não está ligado neste servidor.',
    rede_porta_abrir: 'Depende do ajudante do sistema, que não está ligado neste servidor.', rede_porta_remover: 'Depende do ajudante do sistema, que não está ligado neste servidor.', rede_banda_classes: 'Depende do ajudante do sistema, que não está ligado neste servidor.',
    instalacao_restaurar: 'Restaurar depende do serviço de cópias, que não está ligado neste servidor.',
    instalacao_exportar: 'Em breve.', instalacao_apagar: 'Em breve.', chave_revogar_agente: 'Em breve.',
    // Página (cópia e ao vivo) abre de verdade; o Abrir link desligado que sobra é o de programa/serviço.
    publicado_abrir: 'Programa e serviço dependem do ajudante do sistema, que não está ligado neste servidor.',
    rede_fechar_exposicao: 'Depende do ajudante do sistema, que não está ligado neste servidor.',
    instalacao_copia_agora: 'A cópia na hora depende do serviço de cópias, que não está ligado neste servidor.',
    publicado_republicar: 'A página ao vivo acompanha a pasta: não há cópia para republicar.',
    publicado_programa: 'Programa e serviço dependem do ajudante do sistema, que não está ligado neste servidor.',
    publicado_apagar_processo: 'Programa e serviço dependem do ajudante do sistema, que não está ligado neste servidor.',
    publicado_titulo_porta: 'Serviço exposto: trocar o título pede confirmar a exposição, que esta tela ainda não faz.',
    //  N13: rotas que o servidor não tem.
    conector_adicionar: 'Este servidor ainda não faz isso.', conector_testar: 'Este servidor ainda não faz isso.', conector_reconectar: 'Este servidor ainda não faz isso.',
    // : a tela ao vivo e os cookies dependem da ponte (501); ligar e limpar logins não têm rota.
    navegador_ver: 'Depende da ponte do navegador, que não está ligada neste servidor.', navegador_assumir: 'Depende da ponte do navegador, que não está ligada neste servidor.',
    navegador_importar_cookies: 'Depende da ponte do navegador, que não está ligada neste servidor.', navegador_assumir_ajuda: 'Depende da ponte do navegador, que não está ligada neste servidor.',
    navegador_ligar: 'Este servidor ainda não faz isso.', navegador_limpar_logins: 'Este servidor ainda não faz isso.',
    navegador_novo_site: 'Criar navegador por site pede o cadastro do site, que esta tela ainda não tem.',
    // : abrir sessão na nuvem (POST …/nuvem/sessoes) e ver ao vivo dão 501 (ponte).
    navegador_ver_nuvem: 'Depende da ponte do navegador, que não está ligada neste servidor.',
    navegador_nuvem_abrir: 'Abrir navegador na nuvem depende da ponte do navegador, que não está ligada neste servidor.',
    integracao_adicionar: 'Este servidor ainda não faz isso.', integracao_reconectar: 'Este servidor ainda não faz isso.', integracao_editar: 'Este servidor ainda não faz isso.', integracao_remover: 'Este servidor ainda não faz isso.',
  };
  async function foraDeOnda(v, page, obs, nome, raiz = page) {
    const b = raiz.locator(`[data-fora-de-onda="${nome}"]`).first();
    await b.waitFor({ timeout: 8000 });
    const antes = obs.pedidos.length;
    v.ok(await b.isDisabled(), `${nome}: botão desabilitado`);
    const motivo = await b.evaluate((el) => { const m = document.getElementById(el.getAttribute('aria-describedby') || ''); return m ? m.textContent : ''; });
    v.ok(motivo === (MOTIVOS_ONDA[nome] || 'Ainda não disponível no núcleo novo.'), `${nome}: motivo "${motivo}"`);
    await b.click({ force: true }).catch(() => {});
    await esperar(150);
    v.ok(obs.pedidos.slice(antes).every((x) => x.metodo === 'GET'), `${nome}: nenhum pedido de mudança`);
  }
  const vazamentoDom = (page, valor) => page.evaluate((v) => document.documentElement.outerHTML.includes(v) || JSON.stringify(localStorage).includes(v) || JSON.stringify(sessionStorage).includes(v), valor);

  // =========================================================================================
  // Administradora (ana), desktop claro
  // =========================================================================================
  mundo.perfil = 'admin';
  mundo.resetar();
  let { ctx, page, obs } = await contexto();
  await entrar(page, 'ana');

  await rel.passo('TW-34.1', 'Apps › Apps: 3 sub-vistas, chaves fora de onda (501 no c4_apps.rs) e registros com M-73', async (v) => {
    await ir(page, '/apps/internos', '#vista-apps');
    await page.locator('#vista-apps .sub-aba').nth(2).waitFor();
    const abas = await page.locator('#vista-apps .sub-aba').allInnerTexts();
    v.ok(abas.length === 3 && /Apps/.test(abas[0]) && /Publicados/.test(abas[1]) && /Habilidades/.test(abas[2]), `sub-vistas: ${abas.join(' | ')}`);
    v.ok(!(await page.locator('#vista-apps').innerText()).includes('Comunidade'), 'sem aba de loja externa');
    v.ok(page.url().endsWith('/apps/internos'), `URL canônica ${page.url()}`);
    const bt = page.locator('[data-acao="chaves-app"]').first();
    await bt.waitFor();
    await bt.click();
    // Revisão: gravar e remover chave gastam o Nível 3 e dão 501 no Rust: fora de onda.
    const dlgCh = page.locator('dialog[open]').last();
    await dlgCh.locator('[data-chave-app="API_TOKEN"]').waitFor();
    await foraDeOnda(v, page, obs, 'app_chave_gravar', dlgCh);
    await foraDeOnda(v, page, obs, 'app_chave_remover', dlgCh);
    v.ok(!ultimo(obs, /\/api\/v1\/apps\/[^/]+\/chaves/, 'POST') && !ultimo(obs, /\/api\/v1\/apps\/[^/]+\/chaves\/[^/]+$/, 'DELETE'), 'nenhuma mutação de chave');
    await page.keyboard.press('Escape');
    await page.keyboard.press('Escape');
    await page.locator('[data-acao="registros-app"]').first().click();
    const pre = page.locator('dialog[open] pre.n4t-pre');
    await pre.waitFor();
    v.ok((await pre.innerText()).includes('U+200B'), 'caractere oculto do registro revelado como U+200B');
    await page.keyboard.press('Escape');
  });

  await rel.passo('TW-39.conta', 'Config › Conta: Editar nome manda só {nome} (c3_conta.rs alterar_conta, T3)', async (v) => {
    await ir(page, '/config/conta', '[data-acao="editar-nome"]');
    await page.locator('[data-acao="editar-nome"]').click();
    const dn = page.locator('dialog[open]').filter({ has: page.locator('input[aria-label="Nome"]') });
    await dn.locator('input[aria-label="Nome"]').fill('  Ana Souza ');
    await dn.locator('[data-acao="dialogo-ok"]').click();
    await dn.waitFor({ state: 'detached', timeout: 8000 });
    const pc = ultimo(obs, /^\/api\/v1\/config\/conta$/, 'PATCH');
    v.ok(pc && JSON.stringify(pc.corpo) === JSON.stringify({ nome: 'Ana Souza' }), 'PATCH só com o nome aparado, sem etag_base');
    await page.locator('dd').filter({ hasText: 'Ana Souza' }).first().waitFor({ timeout: 8000 });
    v.ok(true, 'perfil relido com o nome novo');
  });

  await rel.passo('TW-34.2', 'Apps › Publicados: abrir ao público = PATCH {etag_base, visibilidade} + liberar com config_hash_sha256 e Nível 3 (c4_apps.rs, T1)', async (v) => {
    await ir(page, '/apps/publicados', '[data-publicado="proposta"] [data-acao="abrir-publico"]');
    v.ok(await page.locator('[data-seg="quem-ve"] [data-valor="publico"]').count() === 0, 'opção Qualquer um fora do seletor');
    const etag = mundo.publicados[0].etag;
    mundo.expirarProximoDesafio = true;
    await page.locator('[data-publicado="proposta"] [data-acao="abrir-publico"]').click();
    await page.locator('dialog[open] [data-confirmar]').click();
    await confirmarDesafio(page);
    await confirmarDesafio(page); // auth.desafio_expirado → a tela pede um desafio novo, uma vez
    await esperar(400);
    const pa = ultimo(obs, /\/api\/v1\/publicados\/proposta$/, 'PATCH');
    v.ok(pa && JSON.stringify(pa.corpo) === JSON.stringify({ etag_base: etag, visibilidade: 'publico' }), 'PATCH só com etag_base e visibilidade, sem desafio_id');
    const hash = mundo.publicados[0].config_hash_sha256;
    const li = ultimo(obs, /\/api\/v1\/publicados\/proposta\/liberar$/, 'POST');
    v.ok(li && li.corpo.config_hash_sha256 === hash && /^ds_/.test(li.corpo.desafio_id || '') && Object.keys(li.corpo).length === 2, 'liberar com o hash da resposta do PATCH e desafio_id');
    const dp = ultimo(obs, /auth\/nivel3\/desafios$/, 'POST');
    v.ok(dp && JSON.stringify(dp.corpo) === JSON.stringify({ acao_codigo: 'publicados.liberar', alvo: { publicado: 'proposta', config_hash_sha256: hash } }), 'Nível 3 publicados.liberar com o alvo do Rust');
    v.ok(mundo.liberacoes === 1 && mundo.publicados[0].visibilidade === 'publico' && mundo.publicados[0].pendente_liberacao === false, 'aberto e liberado no mundo');
    await page.locator('[data-publicado="proposta"] [data-acao="abrir-publico"]').waitFor({ state: 'detached', timeout: 8000 });
    v.ok(await page.locator('[data-publicado="proposta"] [data-pendente-liberacao]').count() === 0, 'sem pendência depois de liberar');
  });

  await rel.passo('TW-34.2b', 'Apps › Publicados (#3989): novo, senha, domínio e apagar por slug com o corpo e a prova do c4_apps.rs; 501 desligados', async (v) => {
    await ir(page, '/apps/publicados', '[data-publicado="metabase"]');
    const prop = page.locator('[data-publicado="proposta"]');
    // Título e descrição (A3): PATCH {etag_base, titulo, descricao}
    await prop.locator('[data-acao="editar-publicado"]').click();
    const dTx = page.locator('dialog[open]').filter({ has: page.locator('textarea[aria-label="Descrição"]') });
    await dTx.locator('input[aria-label="Título"]').fill('  Proposta 2027 ');
    await dTx.locator('textarea[aria-label="Descrição"]').fill('Versão revisada');
    await dTx.locator('[data-acao="dialogo-ok"]').click();
    await dTx.waitFor({ state: 'detached', timeout: 8000 });
    const pt = ultimo(obs, /\/api\/v1\/publicados\/proposta$/, 'PATCH');
    v.ok(pt && Object.keys(pt.corpo).sort().join() === 'descricao,etag_base,titulo' && pt.corpo.titulo === 'Proposta 2027' && pt.corpo.descricao === 'Versão revisada', 'PATCH de título e descrição aparados, com etag_base');
    await prop.locator('strong').filter({ hasText: 'Proposta 2027' }).waitFor({ timeout: 8000 });
    v.ok(await prop.locator('.orq-card-texto').filter({ hasText: 'Versão revisada' }).count() === 1, 'cartão relido com o título e a descrição');
    // Ao vivo (proposta): abrir link e ligar/desligar de verdade; republicar segue 422 (acompanha a pasta).
    await foraDeOnda(v, page, obs, 'publicado_republicar', prop);
    v.ok(await prop.locator('a[data-acao="abrir-publicado"][href="/publicados/proposta/abrir"]').count() === 1, 'ao vivo: Abrir link vai ao lançador');
    v.ok(await prop.locator('[data-fora-de-onda="publicado_abrir"], [data-fora-de-onda="publicado_ligar"]').count() === 0, 'ao vivo: abrir e ligar não estão fora de onda');
    const etagAntes = mundo.publicados.find((p) => p.slug === 'proposta').etag;
    await prop.locator('[data-acao="ligar-publicado"]:not([disabled])').filter({ hasText: 'Desligar' }).click();
    await page.locator('dialog[open] [data-confirmar]').click();
    await esperar(400);
    const dl = ultimo(obs, /\/api\/v1\/publicados\/proposta\/ligar$/, 'POST');
    v.ok(dl && JSON.stringify(dl.corpo) === JSON.stringify({ ligado: false, etag_base: etagAntes }), 'desligar ao vivo: POST {ligado:false, etag_base}');
    v.ok(mundo.publicados.find((p) => p.slug === 'proposta').estado === 'desligado', 'ao vivo desligado no mundo');
    await prop.locator('[data-acao="ligar-publicado"]').filter({ hasText: 'Ligar' }).waitFor({ timeout: 8000 });
    const abDesl = prop.locator('[data-fora-de-onda="publicado_abrir"]');
    v.ok(await abDesl.count() === 1 && await abDesl.isDisabled(), 'ao vivo desligado: Abrir link desligado ("Só abre publicado ligado.")');
    await prop.locator('[data-acao="ligar-publicado"]').filter({ hasText: 'Ligar' }).click();
    await esperar(400);
    const lg = ultimo(obs, /\/api\/v1\/publicados\/proposta\/ligar$/, 'POST');
    v.ok(lg && lg.corpo.ligado === true && lg.corpo.etag_base !== etagAntes && !('desafio_id' in lg.corpo), 'religar ao vivo (time): sem prova, etag novo');
    v.ok(mundo.publicados.find((p) => p.slug === 'proposta').estado === 'ativo', 'ao vivo ligado de novo');
    await prop.locator('a[data-acao="abrir-publicado"]').waitFor({ timeout: 8000 });
    await foraDeOnda(v, page, obs, 'publicado_abrir', page.locator('[data-publicado="metabase"]'));
    await foraDeOnda(v, page, obs, 'publicado_apagar_processo', page.locator('[data-publicado="metabase"]'));
    v.ok(await page.locator('[data-publicado="metabase"] [data-acao="apagar-publicado"]:not([disabled])').count() === 0, 'apagar porta desligado');
    // : porta com visibilidade gravada senha/publico — o PATCH só de título daria 422 no C4.
    const graf = page.locator('[data-publicado="grafana"]');
    await foraDeOnda(v, page, obs, 'publicado_titulo_porta', graf);
    v.ok(await graf.locator('[data-acao="editar-publicado"]:not([disabled])').count() === 0, 'Editar título some no porta exposto');
    v.ok(await page.locator('[data-publicado="metabase"] [data-acao="editar-publicado"]:not([disabled])').count() === 1, 'porta só do time segue editável');

    // Domínio próprio: PUT {dominio, etag_base, desafio_id} com Nível 3 publicados.dominio.definir {publicado, dominio}
    const dominio = 'status.exemplo.com.br';
    await prop.locator('[data-acao="dominio-pub"]').click();
    await page.locator('dialog[open] input[aria-label="Domínio"]').fill(dominio);
    await page.locator('dialog[open] [data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page);
    await esperar(400);
    const pd = ultimo(obs, /\/api\/v1\/publicados\/proposta\/dominio$/, 'PUT');
    v.ok(pd && pd.corpo.dominio === dominio && typeof pd.corpo.etag_base === 'string' && /^ds_/.test(pd.corpo.desafio_id || '') && Object.keys(pd.corpo).length === 3, 'PUT domínio com etag_base e desafio_id');
    const dd = ultimo(obs, /auth\/nivel3\/desafios$/, 'POST');
    v.ok(dd && JSON.stringify(dd.corpo) === JSON.stringify({ acao_codigo: 'publicados.dominio.definir', alvo: { publicado: 'proposta', dominio } }), 'Nível 3 do domínio com o alvo do Rust');
    v.ok(mundo.publicados.find((p) => p.slug === 'proposta').dominio_proprio === dominio, 'domínio gravado no mundo');
    await prop.locator('[data-acao="remover-dominio"]').waitFor({ timeout: 8000 });
    await prop.locator('[data-acao="remover-dominio"]').click();
    await page.locator('dialog[open] [data-confirmar]').click();
    await confirmarDesafio(page);
    await esperar(400);
    const rd = ultimo(obs, /\/api\/v1\/publicados\/proposta\/dominio$/, 'DELETE');
    v.ok(rd && Object.keys(rd.corpo).sort().join() === 'desafio_id,etag_base', 'DELETE domínio com etag_base e desafio_id');
    v.ok(mundo.publicados.find((p) => p.slug === 'proposta').dominio_proprio === null, 'domínio tirado');

    // Novo publicado (aovivo, com senha): POST CorpoCriarPublicado; programa em contêiner desligado no diálogo
    await page.locator('[data-acao="novo-publicado"]').first().click();
    const dlg = page.locator('dialog[open]');
    await dlg.locator('input[aria-label="Título"]').waitFor({ timeout: 8000 });
    await foraDeOnda(v, page, obs, 'publicado_programa', dlg);
    await dlg.locator('input[aria-label="Título"]').fill('Relatório Q4');
    v.ok(await dlg.locator('input[aria-label="Endereço (slug)"]').inputValue() === 'relatorio-q4', 'slug sugerido pelo título');
    const area = await dlg.locator('select[aria-label="Área"]').inputValue();
    mundo.origensPub.add(`${area}/docs/relatorio`);
    await dlg.locator('input[aria-label="Pasta de origem"]').fill('docs/relatorio');
    await dlg.locator('[data-seg="quem-ve-novo"] [data-valor="senha"]').click();
    const senha = 'senha-do-relatorio-9';
    await dlg.locator('input[aria-label="Senha"]').fill(senha);
    await dlg.locator('input[aria-label="Repita a senha"]').fill(senha);
    await dlg.locator('[data-acao="dialogo-ok"]').click();
    await esperar(400);
    const np = ultimo(obs, /\/api\/v1\/publicados$/, 'POST');
    v.ok(np && JSON.stringify(np.corpo) === JSON.stringify({ slug: 'relatorio-q4', titulo: 'Relatório Q4', modo: 'aovivo', area_id: area, origem_rel: 'docs/relatorio', arquivos_permitidos: ['*'], visibilidade: 'senha', senha }), 'POST com o CorpoCriarPublicado (pasta inteira)');
    v.ok(!(await vazamentoDom(page, senha)), 'senha não fica no DOM nem no armazenamento');
    const rel4 = page.locator('[data-publicado="relatorio-q4"]');
    await rel4.locator('[data-pendente-liberacao] [data-acao="liberar-publicado"]').waitFor({ timeout: 8000 });
    const lib0 = mundo.liberacoes;
    await rel4.locator('[data-acao="liberar-publicado"]').click();
    await confirmarDesafio(page);
    await esperar(400);
    v.ok(mundo.liberacoes === lib0 + 1, 'link com senha liberado pela administradora');

    // Trocar senha: PATCH {etag_base, visibilidade: senha, senha}; a configuração muda e volta a liberar
    await rel4.locator('[data-acao="trocar-senha-pub"]').click();
    const nova = 'outra-senha-forte-7';
    // Outra tela grava antes: o 1º PATCH leva o etag velho (409); o diálogo relê e a 2ª tentativa vai com o novo.
    const pubRel = mundo.publicados.find((p) => p.slug === 'relatorio-q4');
    const etagVelho = pubRel.etag;
    pubRel.etag = 'p-outra-aba';
    const dSenha = page.locator('dialog[open]').filter({ has: page.locator('input[aria-label="Senha nova"]') });
    await dSenha.locator('input[aria-label="Senha nova"]').fill(nova);
    await dSenha.locator('input[aria-label="Repita a senha"]').fill(nova);
    await dSenha.locator('[data-acao="dialogo-ok"]').click();
    await dSenha.locator('[role="alert"]').filter({ hasText: 'mudou em outra tela' }).waitFor({ timeout: 8000 });
    const conflito = ultimo(obs, /\/api\/v1\/publicados\/relatorio-q4$/, 'PATCH');
    v.ok(conflito && conflito.corpo.etag_base === etagVelho, '1ª tentativa com o etag velho dá 409 e o diálogo fica aberto');
    await dSenha.locator('input[aria-label="Senha nova"]').fill(nova);
    await dSenha.locator('input[aria-label="Repita a senha"]').fill(nova);
    await dSenha.locator('[data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page);
    await esperar(400);
    const ps = ultimo(obs, /\/api\/v1\/publicados\/relatorio-q4$/, 'PATCH');
    v.ok(ps && Object.keys(ps.corpo).sort().join() === 'etag_base,senha,visibilidade' && ps.corpo.senha === nova && ps.corpo.visibilidade === 'senha', 'PATCH da senha no CorpoAlterarPublicado');
    v.ok(ps && ps.corpo.etag_base === 'p-outra-aba', '2ª tentativa com o etag relido');
    v.ok(mundo.liberacoes === lib0 + 2 && mundo.publicados.find((p) => p.slug === 'relatorio-q4').pendente_liberacao === false, 'senha nova liberada de novo');

    // Apagar: só da senha (sem domínio, não público) vai sem Nível 3; o público pede publicados.remover
    await rel4.locator('[data-acao="apagar-publicado"]').click();
    await page.locator('dialog[open] input[aria-label="Digite relatorio-q4 para confirmar"]').fill('relatorio-q4');
    await page.locator('dialog[open] [data-confirmar]').click();
    await esperar(400);
    const ap = ultimo(obs, /\/api\/v1\/publicados\/relatorio-q4$/, 'DELETE');
    v.ok(ap && JSON.stringify(ap.corpo) === JSON.stringify({ confirmar_slug: 'relatorio-q4' }), 'DELETE só com confirmar_slug');
    await prop.locator('[data-acao="apagar-publicado"]').click();
    await page.locator('dialog[open] input[aria-label="Digite proposta para confirmar"]').fill('proposta');
    await page.locator('dialog[open] [data-confirmar]').click();
    await confirmarDesafio(page);
    await esperar(400);
    const ap2 = ultimo(obs, /\/api\/v1\/publicados\/proposta$/, 'DELETE');
    v.ok(ap2 && ap2.corpo.confirmar_slug === 'proposta' && /^ds_/.test(ap2.corpo.desafio_id || ''), 'DELETE do público com desafio_id');
    const da = ultimo(obs, /auth\/nivel3\/desafios$/, 'POST');
    v.ok(da && JSON.stringify(da.corpo) === JSON.stringify({ acao_codigo: 'publicados.remover', alvo: { publicado: 'proposta' } }), 'Nível 3 publicados.remover {publicado}');
    v.ok(mundo.publicados.map((p) => p.slug).join() === 'metabase,grafana', 'sobraram só os de modo porta');
    v.ok(obs.pedidos.every((x) => !/\/api\/v1\/publicados\/[^/]+\/(ligar|republicar)$/.test(x.caminho)), 'nenhuma chamada às rotas 501');
    v.ok(mundo.divergencias.length === 0, `sem divergência no mundo: ${JSON.stringify(mundo.divergencias).slice(0, 300)}`);
  });

  await rel.passo('TW-34.3', 'Apps › Apps: Tirar do ar e Quem acessa com Nível 3 do c4_apps.rs; publicar e apagar fora de onda', async (v) => {
    await ir(page, '/apps/internos', '[data-acao="parar-app"]');
    const cartao = page.locator('[data-app]').filter({ has: page.locator('[data-acao="parar-app"]') }).first();
    const app = await cartao.getAttribute('data-app');
    await foraDeOnda(v, page, obs, 'app_publicar', cartao);
    await foraDeOnda(v, page, obs, 'app_apagar', cartao);
    await cartao.locator('[data-acao="parar-app"]').click();
    await page.locator('dialog[open] [data-confirmar]').last().click();
    await confirmarDesafio(page);
    await esperar(400);
    const pa = ultimo(obs, /\/api\/v1\/apps\/[^/]+\/parar$/, 'POST');
    v.ok(pa && Object.keys(pa.corpo).join() === 'desafio_id' && /^ds_/.test(pa.corpo.desafio_id), 'parar só com desafio_id');
    const dp = ultimo(obs, /auth\/nivel3\/desafios$/, 'POST');
    v.ok(dp && JSON.stringify(dp.corpo) === JSON.stringify({ acao_codigo: 'apps.parar', alvo: { app } }), 'Nível 3 apps.parar com alvo {app}');
    v.ok(mundo.appParado === app, 'mundo tirou do ar');
    await ir(page, '/apps/internos', '[data-acao="acessos-app"]');
    await page.locator(`[data-app="${app}"] [data-acao="acessos-app"]`).click();
    const sel = page.locator('dialog[open] select[data-acesso-pessoa="bia"]');
    await sel.waitFor();
    await sel.selectOption('leitura');
    await page.locator('dialog[open] [data-acao="dialogo-ok"]').last().click();
    await confirmarDesafio(page);
    await esperar(400);
    const ac = ultimo(obs, /\/api\/v1\/apps\/[^/]+\/acessos$/, 'PUT');
    const lst = [{ pessoa: 'bia', papel_app: 'leitura', papel_custom: null }];
    v.ok(ac && JSON.stringify(Object.keys(ac.corpo).sort()) === '["desafio_id","pessoas"]' && JSON.stringify(ac.corpo.pessoas) === JSON.stringify(lst), 'acessos com {pessoas, desafio_id}');
    const da = ultimo(obs, /auth\/nivel3\/desafios$/, 'POST');
    v.ok(da && JSON.stringify(da.corpo) === JSON.stringify({ acao_codigo: 'apps.acessos', alvo: { app, pessoas: lst } }), 'Nível 3 apps.acessos com alvo {app, pessoas}');
    v.ok(mundo.acessosApp && mundo.acessosApp.app === app, 'mundo gravou os acessos');
  });

  await rel.passo('TW-35', 'Apps › Habilidades: busca, filtro, roteiro com M-73 e instalação por repositório com revisão', async (v) => {
    await ir(page, '/apps/habilidades', '[data-busca="habilidades"]');
    await page.fill('[data-busca="habilidades"]', 'copy');
    await esperar(250);
    const texto = await page.locator('#vista-apps').innerText();
    v.ok(texto.includes('copy') && !texto.includes('Procedimento de deploy'), 'busca filtra');
    await page.fill('[data-busca="habilidades"]', '');
    await esperar(200);
    await page.locator('[data-acao="ver-roteiro"]').first().click();
    const dlg = page.locator('dialog[open]').last();
    await dlg.waitFor();
    await esperar(300);
    v.ok((await dlg.innerText()).includes('U+202E'), 'roteiro revela U+202E');
    await page.keyboard.press('Escape');
    await page.locator('[data-acao="instalar-habilidade"]').click();
    const d2 = page.locator('dialog[open]').last();
    await d2.locator('[role="radio"][data-valor="repositorio"]').click();
    await d2.locator('input[type="url"]').fill('https://git.nucleo.teste/time/hab.git');
    await d2.locator('[data-acao="dialogo-ok"]').click();
    await page.waitForFunction(() => /Roda script/.test(document.querySelector('dialog[open]:last-of-type')?.innerText || ''), null, { timeout: 8000 });
    v.ok(!!ultimo(obs, /habilidades\/inspecionar$/, 'POST'), 'inspecionar antes de instalar');
    await page.locator('dialog[open] [data-acao="dialogo-ok"]').last().click();
    await esperar(500);
    const inst = ultimo(obs, /habilidades\/instalar$/, 'POST');
    v.ok(inst && inst.corpo.inspecao_id === 'ins1' && inst.corpo.ligar === false, 'instalar com inspecao_id e desligada');
  });

  await rel.passo('TW-36', 'Conexões › Conectores e Integrações: pedido S-24 sem quem, níveis e tabela de usos', async (v) => {
    await ir(page, '/conexoes/conectores', '[data-pedido-conector="41"]');
    v.ok(page.url().endsWith('/conexoes/conectores'), 'deep link /conexoes/conectores');
    // Leo: pedidos de conector vêm de c7_conectores.rs (A1); os de navegador seguem fora do contrato.
    v.ok(!obs.pedidos.some((x) => /\/conexoes\/navegadores\/pedidos/.test(x.caminho)), 'nenhuma chamada a pedidos de navegador');
    v.ok((await page.locator('.sub-aba[data-subvista="conectores"] .n4t-cont').innerText()).trim() === '2', 'aba Conectores com os 2 pendentes');
    const p41 = page.locator('[data-pedido-conector="41"]');
    v.ok((await p41.innerText()).includes('criar_issue em github · 9f2c4e1a7b3d5c60'), 'resumo exato do servidor na tela');
    await p41.locator('[data-acao="permitir-conector"]').click();
    await page.locator('[data-pedido-conector="41"]').waitFor({ state: 'detached', timeout: 8000 });
    const pr = ultimo(obs, /conectores\/pedidos\/41\/responder$/, 'POST');
    v.ok(pr && pr.corpo.decisao === 'permitir' && pr.corpo.resumo === 'criar_issue em github · 9f2c4e1a7b3d5c60' && pr.corpo.pedido_id === '41' && !('quem' in pr.corpo), 'permitir com o resumo exato e sem quem (S-24)');
    await page.locator('[data-pedido-conector="42"] [data-acao="negar-conector"]').click();
    const dn = page.locator('dialog[open]').last();
    await dn.locator('textarea').fill('Agora não');
    await dn.locator('[data-acao="dialogo-ok"]').click();
    await page.locator('[data-pedido-conector="42"]').waitFor({ state: 'detached', timeout: 8000 });
    const ng = ultimo(obs, /conectores\/pedidos\/42\/responder$/, 'POST');
    v.ok(ng && ng.corpo.decisao === 'negar' && ng.corpo.motivo === 'Agora não', 'negar com motivo');
    v.ok(mundo.decisoesConector.map((x) => x.decisao).join() === 'permitir,negar', 'o mundo registrou as duas decisões');
    v.ok(/Nenhum pedido esperando resposta/.test(await page.locator('[data-pedidos="conectores"]').innerText()), 'vazio depois de responder');
    v.ok(await page.locator('[data-conector="gh"]').count() === 1, 'linha do conector');
    //  N13: criar e testar conector não existem no servidor: desligados, sem pedido.
    await foraDeOnda(v, page, obs, 'conector_adicionar');
    await foraDeOnda(v, page, obs, 'conector_testar');
    await ir(page, '/conexoes/integracoes', '[data-integracao="mcp1"]');
    v.ok(await page.locator('[data-integracao="mcp1"] [role="switch"]').count() === 1, 'interruptor da integração');
    v.ok(await page.locator('[data-integracao="mcp1"] [role="switch"]').isDisabled(), 'interruptor desligado: o servidor não tem PATCH de integração');
    for (const n of ['integracao_adicionar', 'integracao_reconectar', 'integracao_editar', 'integracao_remover']) await foraDeOnda(v, page, obs, n);
  });

  await rel.passo('TW-37', 'Conexões › Chaves e Navegadores: cartão seguro direto ao cofre e faixa sem senha no chat', async (v) => {
    await ir(page, '/conexoes/chaves', '[data-acao="guardar-chave"]');
    const cartao = page.locator('article').filter({ has: page.locator('[data-acao="guardar-chave"]') }).first();
    const SEG = 'sk_test_n4t_valor_123456789';
    await cartao.locator('input[type="password"]').fill(SEG);
    await cartao.locator('[data-acao="guardar-chave"]').click();
    await confirmarDesafio(page);
    await esperar(400);
    const p = ultimo(obs, /chaves\/pedidos\/pk1\/guardar$/, 'POST');
    v.ok(p && p.corpo.valor === SEG && p.corpo.cofre_id === 'cf_7Hq2time0001' && !('cofre' in p.corpo), 'guardar vai com valor e cofre_id (id opaco da lista)');
    v.ok(!(await vazamentoDom(page, SEG)), 'valor fora do DOM e do storage');
    v.ok(!JSON.stringify(obs.pedidos.filter((x) => x.metodo === 'GET')).includes(SEG), 'nenhum GET leva o valor');
    const ch = page.locator('[data-chave="OPENAI_KEY"]');
    // Leo: trocar o valor (c5_cofres.rs atualizar_chave) com prova do escopo e etag_base.
    const SEG2 = 'sk_test_n4t_troca_98765';
    await ch.locator('[data-acao="trocar-chave"]').click();
    const dt = page.locator('dialog[open]').last();
    await dt.locator('input[type="password"]').fill(SEG2);
    await dt.locator('[data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page);
    await page.waitForFunction(() => /••••8765/.test(document.querySelector('[data-chave="OPENAI_KEY"]')?.innerText || ''), null, { timeout: 8000 });
    const pt = ultimo(obs, /conexoes\/chaves\/ch_4Kd8time0001$/, 'PUT');
    v.ok(pt && pt.corpo.valor === SEG2 && pt.corpo.etag_base === 'c1' && typeof pt.corpo.desafio_id === 'string' && Object.keys(pt.corpo).length === 3, 'PUT /conexoes/chaves/{id} com valor, etag_base e desafio_id');
    v.ok(!(await vazamentoDom(page, SEG2)), 'valor novo fora do DOM e do storage');
    //  N10: o cartão lê a projeção do servidor (cofre pelo id, expira_em); sem `agentes`, sem "Onde é usada".
    v.ok((await ch.locator('[data-cofre-chave="cf_7Hq2time0001"]').innerText()).trim() === 'Equipe', 'nome do cofre pelo cofre_id');
    v.ok(await ch.locator('[data-vence="1"]').count() === 1, 'aviso de vencimento por expira_em');
    v.ok(await ch.locator('[data-acao="onde-chave"]').count() === 0, 'sem lista de agentes do servidor, sem "Onde é usada"');
    //  N12: mover de cofre (c5_cofres.rs mover_chave), time → pessoal, Nível 3 de administrador.
    const st = page.locator('[data-chave="STRIPE_SECRET"]');
    await st.locator('[data-acao="mover-chave"]').click();
    const dm = page.locator('dialog[open]').last();
    await dm.locator('select[data-campo="cofre-destino"]').selectOption('cf_9Lp4pess0002');
    await dm.locator('[data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page);
    await page.waitForFunction(() => document.querySelector('[data-chave="STRIPE_SECRET"] [data-cofre-chave]')?.getAttribute('data-cofre-chave') === 'cf_9Lp4pess0002', null, { timeout: 8000 });
    const pm = ultimo(obs, /conexoes\/chaves\/ch_[^/]+$/, 'PUT');
    v.ok(pm && pm.corpo.cofre_id === 'cf_9Lp4pess0002' && pm.corpo.ampliar_acesso === false && typeof pm.corpo.etag_base === 'string' && typeof pm.corpo.desafio_id === 'string' && Object.keys(pm.corpo).length === 4, 'PUT mover com cofre_id, etag_base, ampliar_acesso e desafio_id');
    v.ok(mundo.chavesMovidas === 1, 'mundo moveu com a prova de Nível 3 (alvo com origem e destino)');
    await ch.locator('[data-acao="apagar-chave"]').click();
    const da = page.locator('dialog[open]').last();
    await da.locator('input[aria-label^="Digite"]').fill('OPENAI_KEY');
    await da.locator('[data-confirmar]').click();
    await confirmarDesafio(page);
    await esperar(400);
    const pd = ultimo(obs, /conexoes\/chaves\/ch_4Kd8time0001$/, 'DELETE');
    v.ok(pd && Object.keys(pd.corpo).join() === 'desafio_id', 'DELETE /conexoes/chaves/{id} só com desafio_id');
    v.ok(!mundo.chaves.some((x) => x.id === 'ch_4Kd8time0001'), 'mundo apagou pela prova de escopo time (Nível 3, alvo { chave_id })');
    await page.locator('[data-acao="testar-cofre"]').first().click();
    await esperar(300);
    const pt = ultimo(obs, /\/api\/v1\/conexoes\/cofres\/[^/]+\/testar$/, 'POST');
    v.ok(!!pt, 'POST /conexoes/cofres/{id}/testar executado');
    await page.locator('[data-acao="conectar-cofre"]').click();
    const dc = page.locator('dialog[open]').last();
    await dc.locator('input[aria-label="Nome do cofre"]').fill('  Projetos  ');
    for (const ac of ['cofre-proton-pass', 'cofre-onepassword', 'cofre-lastpass', 'cofre-bitwarden']) {
      v.ok(await dc.locator(`[data-acao="${ac}"]`).isEnabled(), `${ac} habilitado`);
    }
    await dc.locator('[data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page);
    await esperar(400);
    const cf = ultimo(obs, /\/api\/v1\/conexoes\/cofres$/, 'POST');
    v.ok(cf && cf.corpo.nome === 'Projetos' && cf.corpo.provedor === 'local_hkdf' && cf.corpo.escopo === 'time' && Array.isArray(cf.corpo.lista_acesso) && cf.corpo.lista_acesso.length === 0 && !('acao' in cf.corpo) && !('tipo' in cf.corpo), 'POST /conexoes/cofres no formato CorpoCriarCofre');
    v.ok(mundo.cofres.some((x) => x.nome === 'Projetos'), 'cofre criado com alvo { nome, provedor, escopo, lista_acesso }');
    await ir(page, '/conexoes/navegadores', '.n4t-faixa-segura');
    v.ok(/nunca pede senha/i.test(await page.locator('.n4t-faixa-segura').first().innerText()), 'faixa: nunca pede senha no chat');
    // : pedidos de ajuda vêm em `ajudas` (c7_conexoes.rs); Dispensar = resolver {acao:"recusar"} em dois cliques.
    const aj = page.locator('[data-pedido-navegador="aj1"]');
    await aj.waitFor({ timeout: 8000 });
    v.ok((await aj.innerText()).includes('loja.teste'), 'cartão de ajuda com o site do pedido');
    // : perfis e sessões como ver_perfil/ver_sessao (c7_conexoes.rs:729/:749).
    v.ok((await page.locator('[data-navegador="nv1"]').innerText()).includes('Navegador do dev'), 'cartão do perfil do funcionário pelo `perfis`');
    v.ok(await page.locator('[data-navegador="nv2"]').count() === 1, 'cartão do perfil por site');
    for (const n of ['navegador_assumir_ajuda', 'navegador_novo_site']) await foraDeOnda(v, page, obs, n);
    for (const n of ['navegador_ver', 'navegador_assumir', 'navegador_ligar', 'navegador_importar_cookies', 'navegador_limpar_logins']) await foraDeOnda(v, page, obs, n, page.locator('[data-navegador="nv1"]'));
    v.ok(!obs.pedidos.some((x) => x.metodo === 'POST' && /\/conexoes\/navegadores\/(?!extensao\/|nuvem\/)[^/]+\/sessoes$/.test(x.caminho)), 'nenhuma sessão ao vivo aberta (o fluxo dá 501)');
    // : extensão e nuvem pelos GET próprios (c7_extensao.rs `ver_sessao`, `ver_sessao_nuvem`, `ver_chave_nuvem`).
    const ext41 = page.locator('[data-sessao-extensao="41"]');
    await ext41.waitFor({ timeout: 8000 });
    v.ok((await ext41.innerText()).includes('Chrome do escritório'), 'cartão da extensão pelo GET …/extensao/sessoes');
    v.ok(await page.locator('[data-sessao-extensao="40"]').count() === 0, 'extensão revogada não aparece');
    v.ok(await page.locator('[data-sessao-nuvem="7"]').count() === 1 && await page.locator('[data-sessao-nuvem="5"] button').count() === 0, 'sessões de nuvem; a concluída sem ações');
    v.ok(/browserbase \(Time\)/.test(await page.locator('[data-chaves-nuvem]').innerText()), 'chaves de nuvem (admin), sem segredo');
    await foraDeOnda(v, page, obs, 'navegador_nuvem_abrir');
    await foraDeOnda(v, page, obs, 'navegador_ver_nuvem', page.locator('[data-sessao-nuvem="7"]'));
    await page.locator('[data-sessao-nuvem="7"]').scrollIntoViewIfNeeded();
    mkdirSync(PRINTS, { recursive: true });
    await page.screenshot({ path: join(PRINTS, 'navegadores-extensao-nuvem-antes.png'), fullPage: true });
    await ext41.locator('[data-seg="modo-extensao-41"] [data-valor="aprovar"]').click();
    await esperar(300);
    const pmExt = ultimo(obs, /\/extensao\/sessoes\/41$/, 'PATCH');
    v.ok(pmExt && JSON.stringify(pmExt.corpo) === '{"modo":"aprovar"}' && mundo.sessoesExtensao.find((x) => x.id === 41).modo === 'aprovar', 'PATCH {modo} (CorpoAlterarSessao)');
    await ext41.locator('[data-acao="pausar-extensao"]').click();
    await ext41.locator('[data-acao="retomar-extensao"]').waitFor({ timeout: 8000 });
    v.ok(JSON.stringify(ultimo(obs, /\/extensao\/sessoes\/41$/, 'PATCH').corpo) === '{"estado":"pausado"}', 'PATCH {estado:"pausado"}');
    const fn7 = page.locator('[data-sessao-nuvem="7"] [data-acao="fechar-nuvem"]');
    await fn7.click();
    v.ok(!ultimo(obs, /\/nuvem\/sessoes\/7$/, 'DELETE'), 'fechar nuvem: primeiro clique só arma');
    await fn7.click();
    await page.locator('[data-sessao-nuvem="7"] [data-acao="fechar-nuvem"]').waitFor({ state: 'detached', timeout: 8000 });
    v.ok(mundo.sessoesNuvem.find((x) => x.id === 7).estado === 'encerrada', 'DELETE …/nuvem/sessoes/7 encerrou');
    await page.locator('[data-acao="parear-extensao"]').click();
    const cod = page.locator('dialog[open] [data-codigo-pareamento]');
    await cod.waitFor({ timeout: 8000 });
    const ppExt = ultimo(obs, /\/extensao\/pareamentos$/, 'POST');
    v.ok(ppExt && ppExt.idem && JSON.stringify(ppExt.corpo) === '{}', 'POST …/pareamentos com Idempotency-Key');
    v.ok(/^CHR-\d{4}-\d{4}$/.test((await cod.innerText()).trim()), 'código de pareamento na tela');
    await page.screenshot({ path: join(PRINTS, 'navegadores-extensao-parear.png'), fullPage: false });
    await page.locator('dialog[open] [data-acao="dialogo-ok"]').click();
    await page.locator('dialog[open] [data-codigo-pareamento]').waitFor({ state: 'detached', timeout: 8000 });
    await page.screenshot({ path: join(PRINTS, 'navegadores-extensao-nuvem-depois.png'), fullPage: true });
    const divNav = mundo.divergencias.filter((x) => /navegadores\/(extensao|nuvem)/.test(JSON.stringify(x)));
    v.ok(divNav.length === 0, `extensão/nuvem sem divergência de esquema: ${JSON.stringify(divNav.slice(0, 2))}`);
    await aj.locator('[data-acao="dispensar-ajuda"]').click();
    v.ok(!ultimo(obs, /ajudas\/aj1\/resolver$/, 'POST'), 'primeiro clique só arma');
    await aj.locator('[data-acao="dispensar-ajuda"]').click();
    await page.locator('[data-pedido-navegador="aj1"]').waitFor({ state: 'detached', timeout: 8000 });
    const rs = ultimo(obs, /ajudas\/aj1\/resolver$/, 'POST');
    v.ok(rs && JSON.stringify(rs.corpo) === '{"acao":"recusar"}', 'resolver {acao:"recusar"}');
  });

  await rel.passo('TW-38.1', 'Config › Agentes (admin): faixas 5 h/semanal por grupo, Antigravity com 2 grupos, estados e Já verifiquei', async (v) => {
    await ir(page, '/config/agentes', '[data-conta="ct_time1"]');
    const grupos = await page.locator('[data-conta="ct_time1"] [data-grupo]').evaluateAll((els) => els.map((e) => e.dataset.grupo));
    v.ok(grupos.includes('gemini') && grupos.includes('claude_gpt') && grupos.length === 2, `grupos antigravity: ${grupos}`);
    v.ok(await page.locator('[data-conta="ct_time1"] progress').count() === 4, '2 grupos × (5 h + semanal) em <progress>');
    const faixa = await page.locator('[data-conta="ct_time1"] [data-grupo="claude_gpt"] progress').first().getAttribute('data-faixa');
    v.ok(faixa === 'critico', `97% marcado crítico (${faixa})`);
    v.ok(await page.locator('[data-agente="gemini"]').count() === 0, 'nenhum provedor gemini à parte');
    v.ok(/O fornecedor pediu verificação/.test(await page.locator('[data-conta="ct_time1"]').innerText()), 'motivo do estado');
    // #104674: Renomear é o lápis no nome (só com o mouse em cima) e Conferir é o símbolo na linha do consumo.
    const lapis = page.locator('[data-conta="ct_pessoal1"] .n4t-conta-nome [data-acao="renomear-conta"]');
    v.ok(await lapis.count() === 1, 'Renomear no nome da conta');
    await page.mouse.move(1, 1);
    await esperar(300);
    const opFora = await lapis.evaluate((el) => getComputedStyle(el).opacity);
    await page.locator('[data-conta="ct_pessoal1"] .n4t-conta-nome strong').hover();
    await esperar(300);
    const opSobre = await lapis.evaluate((el) => getComputedStyle(el).opacity);
    v.ok(opFora === '0' && opSobre === '1', `lápis só com o mouse no nome (fora ${opFora}, em cima ${opSobre})`);
    v.ok(await page.locator('[data-conta="ct_time1"] [data-grupo="gemini"] .n4t-grupo-tit [data-acao="conferir-conta"]').count() === 1, 'Conferir na linha do primeiro grupo de cota');
    v.ok(await page.locator('[data-conta="ct_api1"] .orq-card-cab [data-acao="conferir-conta"]').count() === 1, 'sem consumo, Conferir no cabeçalho');
    v.ok(await page.locator('.n4t-conta .acoes :is([data-acao="renomear-conta"], [data-acao="conferir-conta"])').count() === 0, 'Renomear e Conferir fora da fila de botões');
    v.ok(await page.locator('[data-conta="ct_time1"] .n4t-grupo .n4t-uso > .apoio').count() === 0, 'volta na linha da janela, sem linha própria');
    v.ok(await page.locator('[data-conta="ct_pessoal1"]').evaluate((el) => getComputedStyle(el).alignContent) === 'start', 'cartão mais baixo da linha não espalha as linhas');
    await page.locator('[data-conta="ct_time1"] [data-acao="verificacao-concluida"]').click();
    await esperar(400);
    const vc = ultimo(obs, /contas\/ct_time1\/verificacao-concluida$/, 'POST');
    v.ok(vc && Object.keys(vc.corpo).length === 0, 'Já verifiquei: verificacao-concluida sem prova (agentes_rotas.rs:6540)');
    v.ok(await page.locator('[data-conta="ct_api1"] [data-acao="tornar-padrao"]').count() === 0, 'chave de API sem Tornar padrão');
  });

  await rel.passo('TW-38.email', 'Config › Agentes (#104672): e-mail inteiro com Ocultar e-mails guardado no navegador, plano e tabela sem a coluna do teto', async (v) => {
    await ir(page, '/config/agentes', '[data-conta="ct_pessoal1"]');
    const email = page.locator('[data-conta="ct_pessoal1"] [data-email]');
    v.ok(await email.getAttribute('data-email') === 'inteiro' && (await email.innerText()).trim() === 'ana@exemplo.com', 'e-mail inteiro para o dono');
    v.ok((await page.locator('[data-conta="ct_pessoal1"] [data-plano="max"]').innerText()).trim() === 'Max', 'plano max → Max');
    v.ok(/não informado/.test(await page.locator('[data-conta="ct_time1"] [data-plano=""]').innerText()), 'assinatura sem plano informado diz isso');
    v.ok(await page.locator('[data-conta="ct_api1"] [data-plano]').count() === 0, 'chave de API sem linha de plano');
    const cabs = await page.locator('table:has([data-agente]) th').allInnerTexts();
    v.ok(!cabs.some((t) => /Contas pessoais/.test(t)) && !/\bde 3\b/.test(await page.locator('table:has([data-agente])').innerText()), `tabela de agentes sem quantas/teto: ${cabs.join(' | ')}`);
    const ocultar = page.locator('[data-acao="ocultar-emails"]');
    v.ok(await ocultar.getAttribute('aria-pressed') === 'false', 'Ocultar e-mails começa desligado');
    await ocultar.click();
    await page.locator('[data-conta="ct_pessoal1"] [data-email="oculto"]').waitFor();
    v.ok((await page.locator('[data-conta="ct_pessoal1"] [data-email]').innerText()).trim() === 'a***@e***.com', 'oculto mostra a máscara do servidor');
    v.ok(!(await page.locator('section[aria-label="Minhas contas"]').innerText()).includes('ana@exemplo.com'), 'nenhum e-mail inteiro com o modo ligado');
    await page.reload();
    await page.locator('[data-conta="ct_pessoal1"] [data-email]').waitFor();
    v.ok(await page.locator('[data-conta="ct_pessoal1"] [data-email]').getAttribute('data-email') === 'oculto', 'modo guardado no navegador depois de recarregar');
    await page.locator('[data-acao="ocultar-emails"][aria-pressed="true"]').click();
    await page.locator('[data-conta="ct_pessoal1"] [data-email="inteiro"]').waitFor();
    v.ok(await page.evaluate(() => localStorage.getItem('portal.ocultarEmails')) === null, 'Mostrar e-mails apaga a preferência');
  });

  await rel.passo('TW-38.2', 'Config › Agentes: pausar (N1) e renomear (N2) sem reautenticar; remover pede titular', async (v) => {
    const antes = mundo.desafios.size;
    await page.locator('[data-conta="ct_pessoal1"] [data-acao="pausar-conta"]').click();
    await esperar(400);
    const p = ultimo(obs, /contas\/ct_pessoal1$/, 'PATCH');
    v.ok(p && p.corpo.pausada === true && !p.corpo.desafio_id && p.corpo.etag_base, 'PATCH pausada com etag_base e sem desafio');
    await page.locator('[data-conta="ct_pessoal1"] [data-acao="renomear-conta"]').click();
    await page.locator('dialog[open] input[aria-label="Apelido da conta"]').fill('Max renomeada');
    await page.locator('dialog[open] [data-acao="dialogo-ok"]').click();
    await esperar(400);
    const r = ultimo(obs, /contas\/ct_pessoal1$/, 'PATCH');
    v.ok(r && r.corpo.apelido === 'Max renomeada' && !r.corpo.desafio_id, 'renomear sem desafio');
    v.ok(mundo.desafios.size === antes, 'nenhum desafio aberto em N1/N2');
  });

  await rel.passo('TW-38.3', 'Config › Agentes: adicionar por assinatura (202) abre o painel de login com link noopener noreferrer', async (v) => {
    await page.locator('[data-acao="adicionar-conta"]').click();
    const dlg = page.locator('dialog[open]').last();
    v.ok(await dlg.locator('[data-seg="tipo-conta"] [data-valor="login_assinatura"][aria-checked="true"]').count() === 1, 'assinatura é a forma padrão');
    await dlg.locator('input[aria-label="Apelido"]').fill('Nova assinatura');
    await dlg.locator('[data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page);
    const link = page.locator('[data-login] a[data-acao="abrir-login"]');
    await link.waitFor();
    v.ok((await link.getAttribute('target')) === '_blank', 'abre em aba nova');
    const relAttr = await link.getAttribute('rel');
    v.ok(/noopener/.test(relAttr) && /noreferrer/.test(relAttr), `rel=${relAttr}`);
    v.ok(await page.locator('[data-login] [role="timer"]').count() >= 1, 'contagem até expira_em');
    v.ok(/ABCD-1234/.test(await page.locator('[data-login]').innerText()), 'código do aparelho');
    await page.locator('[data-login] input[aria-label="Código de retorno"]').fill('codigo-ok');
    await page.locator('[data-acao="enviar-codigo"]').click();
    await esperar(400);
    v.ok(!!ultimo(obs, /logins\/lg_\d+\/codigo$/, 'POST'), 'código enviado');
  });

  await rel.passo('TW-38.4', 'Config › Agentes: chave de API exige aviso de cobrança; pedidos do time → Assumir (N3); contingência', async (v) => {
    await page.locator('[data-acao="adicionar-conta"]').click();
    const dlg = page.locator('dialog[open]').last();
    await dlg.locator('[data-seg="tipo-conta"] [data-valor="chave_api"]').click();
    await dlg.locator('input[aria-label="Apelido"]').fill('API');
    await dlg.locator('input[type="password"]').fill('sk-n4t-chave-0000');
    await dlg.locator('[data-acao="dialogo-ok"]').click();
    v.ok(/cobrança/i.test(await dlg.locator('[role="alert"]').innerText()), 'recusa sem ciência da cobrança');
    await dlg.locator('input[aria-label="Estou ciente da cobrança por uso"]').check();
    await dlg.locator('[data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page);
    await esperar(400);
    const p = ultimo(obs, /\/api\/v1\/config\/agentes\/contas$/, 'POST');
    v.ok(p && p.corpo.tipo === 'chave_api' && p.corpo.cobranca && p.corpo.cobranca.ciente === true && p.corpo.cobranca.aviso_versao === 'cob-v2', 'cobranca.aviso_versao enviado');
    await page.locator('[data-pedido-login="lg_pedido1"] [data-acao="assumir-login"]').click();
    await confirmarDesafio(page);
    await esperar(400);
    v.ok(!!ultimo(obs, /logins\/lg_pedido1\/assumir$/, 'POST'), 'Assumir chamado com Nível 3');
    await page.locator('[data-switch="esperar_no_limite"]').click();
    await page.locator('[data-seg="fila-estrategia"] [data-valor="renova_primeiro"]').click();
    v.ok(/semanal/i.test(await page.locator('[data-fila-estrategia-desc]').innerText()), 'descrição de renova_primeiro');
    await page.locator('[data-fila="ct_time1"] [data-acao="fila-subir"]').click();
    await page.locator('[data-acao="salvar-fila"]').click();
    await esperar(400);
    const f = ultimo(obs, /agentes\/fila$/, 'PUT');
    v.ok(f && f.corpo.esperar_no_limite === true && f.corpo.estrategia === 'renova_primeiro' && f.corpo.itens[0].conta_id === 'ct_time1' && typeof f.corpo.itens[0].entra === 'boolean', 'fila com esperar_no_limite, estrategia renova_primeiro, ordem e entra');
    // Consumo do N3-B montado no ponto da Config (aba Tokens, sem repetir os limites dos cartões).
    const cons = page.locator('section[data-consumo="n3b"]');
    await cons.waitFor();
    await cons.locator('[role="radiogroup"][aria-label="Agrupar"] [data-valor="funcionario"]').click();
    await cons.locator('tr[data-chave="@dev"]').waitFor();
    await cons.locator('[role="radiogroup"][aria-label="Agrupar"] [data-valor="modelo"]').click();
    await cons.locator('tr[data-chave="claude-opus-5-5"]').waitFor();
    v.ok(await cons.locator('[data-grupo]').count() === 0, 'consumo N3-B na aba Tokens, sem repetir os limites');
  });

  await rel.passo('TW-38.fila', 'Config › Agentes: seletor de estratégia da fila (renova_primeiro) salva e persiste', async (v) => {
    await ir(page, '/config/agentes', '[data-seg="fila-estrategia"]');
    await page.locator('[data-seg="fila-estrategia"] [data-valor="renova_primeiro"]').click();
    v.ok(/semanal/i.test(await page.locator('[data-fila-estrategia-desc]').innerText()), 'descrição de renova_primeiro');
    await page.locator('[data-acao="salvar-fila"]').click();
    await esperar(400);
    const f = ultimo(obs, /agentes\/fila$/, 'PUT');
    v.ok(f && f.corpo.estrategia === 'renova_primeiro', 'PUT /config/agentes/fila envia estrategia=renova_primeiro');
    await ir(page, '/config/agentes', '[data-seg="fila-estrategia"]');
    v.ok((await page.locator('[data-seg="fila-estrategia"] [data-valor="renova_primeiro"]').getAttribute('aria-checked')) === 'true', 'renova_primeiro persiste após recarregar');
  });

  await rel.passo('TW-38.5', 'Config › Pessoas, Avisos (QR em canvas), Roteador (pergunta_sempre + S-24) e Ditado', async (v) => {
    await ir(page, '/config/pessoas', '[data-pessoa="ana"]');
    v.ok(await page.locator('[data-pessoa="ana"] select[data-papel]').isDisabled(), 'único administrador não se rebaixa');
    await page.locator('[data-pessoa="bia"] select[data-papel]').selectOption('administrador');
    await confirmarDesafio(page);
    await esperar(400);
    const pp = ultimo(obs, /config\/pessoas\/bia$/, 'PATCH');
    v.ok(pp && pp.corpo.papel === 'administrador' && /^ds_/.test(pp.corpo.desafio_id || ''), 'promoção com 2FA forte');
    // H: sem etag_base; alvo do desafio = corpo sem desafio_id + pessoa.
    v.ok(JSON.stringify(Object.keys(pp.corpo).sort()) === '["desafio_id","papel"]', 'PATCH de pessoa sem etag_base');
    const dp = ultimo(obs, /auth\/nivel3\/desafios$/, 'POST');
    v.ok(dp && JSON.stringify(dp.corpo) === JSON.stringify({ acao_codigo: 'pessoas.editar', alvo: { papel: 'administrador', pessoa: 'bia' } }), 'alvo do desafio = corpo + pessoa');
    await ir(page, '/config/pessoas', '[data-pessoa="bia"]');
    // T1: revogar = suspender (c3_pessoas.rs), com a prévia do impacto-desativacao antes.
    await page.locator('[data-pessoa="bia"] [data-acao="revogar-pessoa"]').click();
    const dlgR = page.locator('dialog[open]').filter({ has: page.locator('[data-impacto="bia"]') });
    await dlgR.waitFor();
    v.ok(ultimo(obs, /config\/pessoas\/bia\/impacto-desativacao$/, 'GET'), 'prévia lida antes de confirmar');
    v.ok((await dlgR.locator('[data-chaves-rotacionar]').innerText()).includes('OPENAI_KEY'), 'prévia lista as chaves para trocar (só nomes)');
    v.ok(!ultimo(obs, /config\/pessoas\/bia\/suspender$/, 'POST'), 'nada suspenso antes do clique');
    await dlgR.locator('[data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page);
    await dlgR.waitFor({ state: 'detached', timeout: 8000 });
    const su = ultimo(obs, /config\/pessoas\/bia\/suspender$/, 'POST');
    v.ok(su && Object.keys(su.corpo).join() === 'desafio_id' && /^ds_/.test(su.corpo.desafio_id), 'suspender só com desafio_id');
    const dps = ultimo(obs, /auth\/nivel3\/desafios$/, 'POST');
    v.ok(dps && JSON.stringify(dps.corpo) === JSON.stringify({ acao_codigo: 'pessoas.suspender', alvo: { pessoa: 'bia' } }), 'Nível 3 pessoas.suspender com alvo {pessoa}');
    v.ok(mundo.suspensoes.join() === 'bia', 'suspensa no mundo');
    await page.locator('[data-pessoa="bia"] [data-estado-pessoa="suspensa"]').waitFor({ timeout: 8000 });
    v.ok(await page.locator('[data-pessoa="bia"] [data-acao="revogar-pessoa"]').count() === 0, 'conta suspensa sem Revogar');
    v.ok(await page.locator('[data-pessoa="ana"] [data-acao="revogar-pessoa"]').count() === 0, 'nunca a própria conta');
    await foraDeOnda(v, page, obs, 'pessoa_perfil');
    v.ok((await page.locator('[data-escopo-pessoa="bia"]').innerText()).includes('Completo'), 'perfil mostra o escopo_acesso atual');
    // T2: projetos = áreas; um PUT /areas/{id}/membros por área que mudou, com Nível 3 cada.
    v.ok((await page.locator('[data-projetos="bia"]').innerText()).trim() === 'Trabalho', 'projetos da bia lidos das áreas');
    await page.locator('[data-pessoa="bia"] [data-acao="projetos-pessoa"]').click();
    const dPj = page.locator('dialog[open]').filter({ has: page.locator('input[data-area="clientes"]') });
    await dPj.locator('input[data-area="clientes"]').check();
    await dPj.locator('select[data-papel-area="clientes"]').selectOption('somente_leitura');
    // Outra aba (ou o agente) inclui o Davi em Clientes enquanto o diálogo está aberto: a tela relê a área,
    // avisa que mudou e grava sobre a lista atual, sem tirar o Davi.
    mundo.pessoas.push({ pessoa: 'davi', nome: 'Davi', email_mascarado: 'd***@e***.com', papel: 'usuario', estado: 'ativa', escopo_acesso: 'completo', perfil: 'operador', projetos: [], dois_passos: false, etag: 'pd' });
    mundo.areasMembros.get('clientes').membros.push({ pessoa: 'davi', papel_area: 'operador', adicionado_em: Math.floor(Date.now() / 1000) });
    // A4: depois da prova, outra escrita põe a Eva: o PUT volta 409 area.conflito_versao, a tela relê, pergunta de
    // novo e grava com o etag_membros novo e outra prova.
    mundo.pessoas.push({ pessoa: 'eva', nome: 'Eva', email_mascarado: 'e***@e***.com', papel: 'usuario', estado: 'ativa', escopo_acesso: 'completo', perfil: 'operador', projetos: [], dois_passos: false, etag: 'pe' });
    mundo.conflitoMembrosDepoisDaProva = { pessoa: 'eva', papel_area: 'operador' };
    const putsAntes = obs.pedidos.filter((x) => /^\/api\/v1\/areas\/clientes\/membros$/.test(x.caminho)).length;
    await dPj.locator('[data-acao="dialogo-ok"]').click();
    const aviso = () => page.locator('dialog[open]').filter({ hasText: 'A área Clientes mudou' });
    await aviso().waitFor({ timeout: 8000 });
    v.ok(!obs.pedidos.some((x) => /auth\/nivel3\/desafios$/.test(x.caminho) && x.corpo.acao_codigo === 'areas.membros_definir'), 'releu e avisou antes de pedir o desafio');
    await aviso().locator('[data-confirmar]').click();
    await confirmarDesafio(page);
    await aviso().waitFor({ timeout: 8000 });
    v.ok(true, 'depois do 409 pergunta de novo');
    await aviso().locator('[data-confirmar]').click();
    await confirmarDesafio(page);
    await dPj.waitFor({ state: 'detached', timeout: 8000 });
    v.ok(obs.pedidos.some((x) => x.metodo === 'GET' && x.caminho === '/api/v1/areas/clientes'), 'releu GET /areas/clientes antes do PUT');
    const puts = obs.pedidos.filter((x) => /^\/api\/v1\/areas\/clientes\/membros$/.test(x.caminho)).slice(putsAntes);
    v.ok(puts.length === 2 && puts[0].corpo.etag_base !== puts[1].corpo.etag_base, 'dois PUTs, o segundo com o etag_membros relido');
    const pm = ultimo(obs, /^\/api\/v1\/areas\/clientes\/membros$/, 'PUT');
    const esperado = [{ pessoa: 'ana', papel_area: 'administrador' }, { pessoa: 'davi', papel_area: 'operador' }, { pessoa: 'eva', papel_area: 'operador' }, { pessoa: 'bia', papel_area: 'somente_leitura' }];
    v.ok(['davi', 'eva'].every((q) => mundo.areasMembros.get('clientes').membros.some((m) => m.pessoa === q)), 'Davi e Eva, das outras escritas, continuam na área');
    v.ok(pm && JSON.stringify(pm.corpo.membros) === JSON.stringify(esperado) && /^ds_/.test(pm.corpo.desafio_id || '') && Object.keys(pm.corpo).sort().join() === 'desafio_id,etag_base,membros', 'PUT com etag_base, a lista inteira e desafio_id');
    const dpm = ultimo(obs, /auth\/nivel3\/desafios$/, 'POST');
    v.ok(dpm && JSON.stringify(dpm.corpo) === JSON.stringify({ acao_codigo: 'areas.membros_definir', alvo: { etag_base: pm.corpo.etag_base, membros: esperado, area: 'clientes' } }), 'Nível 3 areas.membros_definir com alvo {etag_base, membros, area}');
    v.ok(!obs.pedidos.some((x) => /areas\/trabalho\/membros$/.test(x.caminho)), 'área sem mudança não é gravada');
    await page.locator('[data-projetos="bia"]').filter({ hasText: 'Clientes' }).waitFor({ timeout: 8000 });
    v.ok(true, 'cartão relido com Clientes');
    await ir(page, '/config/avisos', '[data-acao="parear-aparelho"]');
    await page.locator('[data-acao="parear-aparelho"]').click();
    // : escopo Administração para administrador, com aviso de Nível 3.
    const dlgP = page.locator('dialog[open]').last();
    v.ok(await dlgP.locator('[data-seg="escopo-aparelho"] [data-valor="admin"]').count() === 1, 'opção Administração para administrador');
    await page.locator('dialog[open] [data-acao="dialogo-ok"]').last().click();
    const qr = page.locator('dialog[open] canvas.n4t-qr');
    await qr.waitFor();
    v.ok((await qr.getAttribute('style')) === null, 'QR em <canvas> sem style=');
    // a95fd11: SAS errado é 409 sas_divergente com texto claro e o diálogo segue aberto.
    await page.locator('dialog[open] input[aria-label^="Código de 4 dígitos"]').fill('0000');
    // I: com os 4 dígitos, a tela lê o pedido e mostra nome e plataforma como texto.
    const nomeAp = page.locator('dialog[open] [data-pareamento="nome"]');
    await nomeAp.waitFor({ timeout: 8000 });
    v.ok((await nomeAp.textContent()) === 'Pixel <b>da Bia</b>' && await nomeAp.locator('b').count() === 0, 'nome do aparelho só como texto');
    v.ok((await page.locator('dialog[open] [data-pareamento="plataforma"]').textContent()) === 'android', 'plataforma do pedido');
    v.ok(!!ultimo(obs, /aparelhos\/parear\/[^/]+$/, 'GET'), 'GET do pedido de pareamento');
    await page.locator('dialog[open] [data-acao="dialogo-ok"]').last().click();
    await esperar(400);
    v.ok((await page.locator('dialog[open]').last().textContent()).includes('não confere com o do aparelho'), 'sas_divergente vira mensagem clara');
    await page.locator('dialog[open] input[aria-label^="Código de 4 dígitos"]').fill('4821');
    await page.locator('dialog[open] [data-acao="dialogo-ok"]').last().click();
    await esperar(400);
    v.ok(ultimo(obs, /aparelhos\/parear\/[^/]+\/confirmar$/, 'POST').corpo.sas === '4821', 'SAS digitado na tela confiável');
    // Item G: corpos de m1_aparelhos.rs (deny_unknown_fields).
    v.ok(JSON.stringify(ultimo(obs, /aparelhos\/parear$/, 'POST').corpo) === '{"escopo_sugerido":"operacao"}', 'parear manda {escopo_sugerido}');
    v.ok(JSON.stringify(Object.keys(ultimo(obs, /aparelhos\/parear\/[^/]+\/confirmar$/, 'POST').corpo).sort()) === '["escopo","sas"]', 'confirmar manda só {sas, escopo}');
    await ir(page, '/config/trabalho', '[data-seg="classe-modo"]');
    v.ok(await page.locator('[data-seg="classe-modo"] [data-valor="pergunta_sempre"][aria-checked="true"]').count() === 1, 'pergunta_sempre marcado');
    v.ok(/sempre pedem a tua confirmação/.test(await page.locator('.n4t-faixa-segura').innerText()), 'faixa S-24');
    await page.locator('[data-limite-no] [data-acao="limite-mais"]').click();
    v.ok((await page.locator('[data-limite-no] output').innerText()) === '5', 'teto por máquina +1');
    await ir(page, '/config/ditado', 'canvas.n4t-medidor');
    v.ok(await page.locator('[data-seg="motor-ditado"] [role="radio"]').count() === 2, 'motor local ou servidor');
  });

  await rel.passo('TW-39', 'Config › Empresa, Onde roda (assistente sozinho→no), Atualizações (etapas) e Ajuda (relato revisável)', async (v) => {
    await ir(page, '/config/instalacao', '[data-modo="no"]');
    v.ok(await page.locator('.n4t-modos [role="radio"]').count() === 3, '3 modos');
    v.ok(await page.locator('[data-modo="no"]').isDisabled() && await page.locator('[data-fora-de-onda="instalacao_transicao"]').count() === 2, 'trocar de modo fora de onda');
    v.ok(/Ainda não disponível no núcleo novo\./.test(await page.locator('section[aria-label="Modo"]').innerText()), 'motivo da troca de modo');
    for (const n of ['instalacao_endereco', 'instalacao_restaurar', 'instalacao_copia_agora', 'instalacao_exportar', 'instalacao_apagar']) await foraDeOnda(v, page, obs, n);
    await ir(page, '/config/atualizacoes', '[data-acao="aplicar-atualizacao"]');
    v.ok(await page.locator('[data-acao="aplicar-atualizacao"]').isEnabled(), 'aplicar-atualizacao habilitado');
    await page.locator('[data-acao="aplicar-atualizacao"]').click();
    await esperar(300);
    v.ok(!!ultimo(obs, /\/api\/v1\/config\/atualizacoes\/aplicar$/, 'POST'), 'POST /config/atualizacoes/aplicar executado');
    await foraDeOnda(v, page, obs, 'atualizacao_voltar');
    await fetch(`${alvoIp}/_sim/evento`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ nome: 'atualizacao.etapa', global: true, dados: { etapa: 'copia', estado: 'andando', pct: 40 } }) });
    await page.waitForFunction(() => document.querySelector('[data-etapa="copia"] progress')?.value === 40, null, { timeout: 8000 });
    v.ok(true, 'etapa ao vivo por SSE em <progress>');
    v.ok(await page.locator('[data-acao="voltar-versao"]').count() === 0, 'voltar escondido durante a atualização');
    await ir(page, '/config/ajuda', '[data-acao="reportar-problema"]');
    v.ok(await page.locator('[data-licenca="OFL-1.1"] a[target="_blank"]').count() === 3, 'licenças com texto integral');
    await page.locator('[data-acao="reportar-problema"]').click();
    const dlg = page.locator('dialog[open]').last();
    await dlg.locator('textarea[aria-label="O que aconteceu"]').fill('Falhou com Bearer abcdefghijklmnop1234 e ana@empresa.com em /home/ana/x');
    await dlg.locator('[data-acao="dialogo-ok"]').click();
    const pre = dlg.locator('pre');
    await pre.waitFor();
    const txt = await pre.innerText();
    v.ok(!txt.includes('abcdefghijklmnop1234') && !txt.includes('ana@empresa.com') && txt.includes('/home/~'), 'prévia sanitizada');
    await dlg.locator('[data-acao="dialogo-ok"]').click();
    await esperar(400);
    v.ok(mundo.relatos.length === 1 && mundo.relatos[0].texto_revisado === txt, 'envia exatamente o texto revisado');
    await ir(page, '/config/empresa', '[data-acao="abrir-guia"]');
    v.ok(await page.locator('[data-projeto="trabalho"]').count() === 1, 'projetos da empresa');
  });

  await rel.passo('TW-58', 'Conexões › Servidores › parear › estacao › Rede: ao vivo, 24 h/7 d/30 d, cota e projeções', async (v) => {
    await ir(page, '/conexoes/servidores/parear', '[data-rede-no="no-estacao"]');
    await page.locator('[data-rede-no="no-estacao"]').click();
    await page.waitForURL('**/conexoes/maquinas/no-estacao/rede');
    await page.waitForFunction(() => /Agora:/.test(document.querySelector('.n4t-vivo')?.innerText || ''));
    v.ok(true, 'taxa ao vivo por /rede/ao-vivo');
    v.ok(await page.locator('#vista-conexoes .n4t-uso progress').count() === 1, 'cota em <progress>');
    v.ok(/Projeção nos próximos 7 dias/.test(await page.locator('#vista-conexoes').innerText()), 'projeções');
    await page.locator('canvas.n4t-grafico').waitFor();
    await page.locator('[data-seg="janela-rede"] [data-valor="30d"]').click();
    await esperar(400);
    v.ok(/grao=dia/.test(ultimo(obs, /rede\/uso$/).caminho + '?') || obs.pedidos.some((p) => p.caminho === '/api/v1/rede/uso'), 'troca de janela pede /rede/uso');
    v.ok(!(await page.locator('#vista-conexoes').innerText()).includes('outros'), 'linha outros filtrada');
  });

  await rel.passo('TW-59', 'Config › Rede e firewall: 6 abas, regras nossas/de fora, porta proibida, bloqueio, banda, exposição', async (v) => {
    await ir(page, '/config/rede', '[data-rede-aba="firewall"]');
    v.ok(await page.locator('[data-rede-aba]').count() === 7, '7 abas (com Tráfego e Borda)');
    v.ok(/orq:p1/.test(await page.locator('section[aria-label="Regras nossas"]').innerText()), 'regra nossa marcada orq:<id>');
    v.ok(/DOCKER/.test(await page.locator('section[aria-label="Regras de fora"]').first().innerText()), 'regra de fora só leitura');
    await foraDeOnda(v, page, obs, 'rede_porta_abrir');
    await foraDeOnda(v, page, obs, 'rede_porta_remover');
    await page.locator('[data-rede-aba="bloqueios"]').click();
    await page.locator('[data-acao="bloquear"]').click();
    const d2 = page.locator('dialog[open]').last();
    await d2.locator('input[aria-label="Endereço ou faixa (CIDR)"]').fill('192.0.2.9/32');
    await d2.locator('input[aria-label="Motivo"]').fill('teste');
    await d2.locator('[data-acao="dialogo-ok"]').click();
    await esperar(400);
    const bq = ultimo(obs, /config\/rede\/bloqueios$/, 'POST');
    v.ok(bq && !bq.corpo.desafio_id, 'bloqueio estreito e curto sem Nível 3');
    await page.locator('[data-acao="bloquear"]').click();
    const d3 = page.locator('dialog[open]').last();
    await d3.locator('input[aria-label="Endereço ou faixa (CIDR)"]').fill('192.0.0.0/4');
    await d3.locator('[data-acao="dialogo-ok"]').click();
    v.ok(/Prefixo fora do limite/.test(await d3.locator('[role="alert"]').innerText()), 'prefixo fora de /8../32 recusado na tela');
    await d3.locator('input[aria-label="Endereço ou faixa (CIDR)"]').fill('192.0.0.0/16');
    await d3.locator('[data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page);
    // 192.0.0.0/16 cobre a sessão da bia: 409 → "isto derruba a sessão de bia" → reenvio com confirmar_derrubar.
    const dd = page.locator('dialog[open]').filter({ has: page.locator('[data-confirmar]') }).last();
    await dd.waitFor();
    v.ok(/derruba a sessão de bia/.test(await dd.innerText()), 'aviso nomeia a sessão derrubada');
    await dd.locator('[data-confirmar]').click();
    await confirmarDesafio(page);
    await esperar(400);
    const bqA = ultimo(obs, /config\/rede\/bloqueios$/, 'POST');
    v.ok(/^ds_/.test(bqA.corpo.desafio_id || '') && bqA.corpo.confirmar_derrubar === true, 'bloqueio amplo com Nível 3 e confirmar_derrubar');
    v.ok(mundo.rede.bloqueios.some((x) => x.cidr === '192.0.0.0/16'), 'bloqueio gravado depois da confirmação');
    await page.locator('[data-bloqueio="b1"] [data-acao="desbloquear"]').click();
    await esperar(400);
    const db1 = ultimo(obs, /config\/rede\/bloqueios\/b1$/, 'DELETE');
    v.ok(db1 && !db1.corpo.desafio_id && !mundo.rede.bloqueios.some((x) => x.id === 'b1'), 'desbloquear /32 de 1 dia sem Nível 3');
    const amplo = mundo.rede.bloqueios.find((x) => x.cidr === '192.0.0.0/16');
    mundo.expirarProximoDesafio = true;
    await page.locator(`[data-bloqueio="${amplo.id}"] [data-acao="desbloquear"]`).click();
    await confirmarDesafio(page);
    await confirmarDesafio(page); // auth.desafio_expirado → a tela pede um desafio novo
    await esperar(400);
    v.ok(/^ds_/.test(ultimo(obs, /config\/rede\/bloqueios\/b\d+$/, 'DELETE').corpo.desafio_id || '') && !mundo.rede.bloqueios.some((x) => x.id === amplo.id), 'desbloquear faixa ampla/permanente com Nível 3 (desafio_id no DELETE)');
    v.ok(await page.locator('[data-seg="escudo-l4"] [role="radio"]').count() === 3, 'escudo L4');
    await page.locator('[data-rede-aba="banda"]').click();
    await foraDeOnda(v, page, obs, 'rede_banda_classes');
    // T1: limites por item ligados (c11_rede.rs, MutarAdminSemNivel3): POST sem prova, DELETE com ?id=.
    const antesLim = mundo.rede.limites.length;
    await page.locator('[data-acao="novo-limite"]').click();
    const dLim = page.locator('dialog[open]').filter({ has: page.locator('[data-campo="alvo_ref"]') });
    await dLim.locator('[data-campo="alvo_ref"]').fill('garimpo');
    await dLim.locator('[data-campo="teto_saida"]').fill('1024');
    await dLim.locator('[data-acao="dialogo-ok"]').click();
    await dLim.waitFor({ state: 'detached', timeout: 8000 });
    const pl = ultimo(obs, /config\/rede\/banda\/limites$/, 'POST');
    v.ok(pl && JSON.stringify(pl.corpo) === JSON.stringify({ alvo_tipo: 'app', alvo_ref: 'garimpo', classe: 'servicos', teto_saida_kbit: 1024, cota_acao: 'avisar' }), 'POST no formato EntradaLimiteItem, sem desafio_id');
    const novoLim = mundo.rede.limites.find((x) => x.alvo_ref === 'garimpo');
    v.ok(novoLim && mundo.rede.limites.length === antesLim + 1, 'limite gravado');
    await page.locator(`[data-limite="${novoLim.id}"] [data-acao="remover-limite"]`).click();
    await page.locator('dialog[open] [data-confirmar]').click();
    await page.locator(`[data-limite="${novoLim.id}"]`).waitFor({ state: 'detached', timeout: 8000 });
    v.ok(ultimo(obs, /config\/rede\/banda\/limites$/, 'DELETE') && !mundo.rede.limites.some((x) => x.id === novoLim.id), 'DELETE /limites?id= removeu');
    v.ok(!obs.pedidos.some((x) => /banda\/limites\/./.test(x.caminho)), 'nunca /limites/{id}');
    // Borda (borda.rs): diagnóstico e plano; gravar o tipo manda versao_base e o alvo só na Cloudflare.
    await page.locator('[data-rede-aba="borda"]').click();
    await page.locator('[data-item="escutas_fora_do_laco"]').waitFor();
    await page.locator('select[data-campo="tipo"]').selectOption('cloudflare_tunel');
    await page.locator('input[data-campo="host"]').fill('portal.exemplo.com');
    await page.locator('[data-acao="gravar-borda"]').click();
    await esperar(400);
    const pb = ultimo(obs, /config\/rede\/borda$/, 'PUT');
    v.ok(pb && pb.corpo.tipo === 'cloudflare_tunel' && pb.corpo.host === 'portal.exemplo.com' && pb.corpo.versao_base === 0 && pb.corpo.zona === null, 'PUT da borda com versao_base e alvo');
    v.ok(mundo.rede.borda.tipo === 'cloudflare_tunel' && mundo.rede.borda.versao === 1, 'borda gravada');
    await page.locator('[data-rede-aba="versoes"]').click();
    await page.locator('[data-versao="3"]').waitFor();
    v.ok(true, 'histórico de versões');
  });

  await rel.passo('TW-60', 'Faixa global da alteração aberta: em todas as telas, contagem, gesto novo, prova e desfazer', async (v) => {
    await page.locator('[data-rede-aba="exposicao"]').click();
    await foraDeOnda(v, page, obs, 'rede_fechar_exposicao');
    // A alteração em duas fases agora nasce da gestão do firewall (PUT /config/rede, com consumidor no Rust).
    await page.locator('[data-rede-aba="firewall"]').click();
    await page.locator('[data-seg="gestao-firewall"] [data-valor="nft_proprio"]').click();
    await confirmarDesafio(page);
    const faixa = page.locator('#n4t-faixa-rede:not([hidden])');
    await faixa.waitFor();
    const gx = ultimo(obs, /\/api\/v1\/config\/rede$/, 'PUT');
    v.ok(gx && gx.corpo.gestao_firewall === 'nft_proprio' && /^ds_/.test(gx.corpo.desafio_id || ''), 'gestão do firewall com Nível 3 abre alteração');
    v.ok(await faixa.locator('[role="timer"]').count() === 1, 'contagem regressiva');
    await ir(page, '/caixa');
    await page.locator('#n4t-faixa-rede:not([hidden])').waitFor();
    v.ok(true, 'faixa continua em outra tela (Caixa)');
    v.ok(await page.locator('#n4t-faixa-rede [data-acao="confirmar-alteracao"]').isDisabled(), 'após recarga não há token: Confirmar travado, resta Desfazer');
    await page.locator('#n4t-faixa-rede [data-acao="desfazer-alteracao"]').click();
    await page.locator('#n4t-faixa-rede').waitFor({ state: 'hidden' });
    v.ok(!mundo.alteracao, 'Desfazer agora cancela');
    await ir(page, '/config/rede', '[data-rede-aba="firewall"]');
    await page.locator('[data-acao="alterar-emergencia"]').click();
    const d = page.locator('dialog[open]').last();
    await d.locator('input[aria-label="Porta de emergência"]').fill('2200');
    await d.locator('[data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page);
    await page.locator('#n4t-faixa-rede:not([hidden])').waitFor();
    v.ok(/emergência/i.test(await page.locator('#n4t-faixa-rede').innerText()), 'instrução de prova pela porta de emergência');
    v.ok(/mesma família|IPv4 ou IPv6/i.test(await page.locator('#n4t-faixa-rede').innerText()), 'mesma família de endereço');
    const bt = page.locator('#n4t-faixa-rede [data-acao="confirmar-alteracao"]');
    await bt.evaluate((b) => b.click()); // clique sintético: não pode confirmar
    await esperar(200);
    v.ok(!!mundo.alteracao, 'clique sintético não confirma (gesto novo)');
    mundo.alteracao.prova_vista = true;
    await fetch(`${alvoIp}/_sim/evento`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ nome: 'rede.alteracao', global: true, dados: { id: mundo.alteracao.id, estado: 'aberta' } }) });
    await page.waitForFunction(() => document.querySelector('#n4t-faixa-rede [data-prova]')?.dataset.prova === 'vista', null, { timeout: 8000 });
    v.ok(true, 'prova_vista ao vivo');
    await esperar(1300);
    await bt.click();
    await page.locator('#n4t-faixa-rede').waitFor({ state: 'hidden' });
    v.ok(!mundo.alteracao && !!ultimo(obs, /alteracoes\/[^/]+\/confirmar$/, 'POST').corpo.token_confirmacao, 'Confirmar com token depois do gesto novo');
  });

  await rel.passo('TW-40.a', 'Orçamento: cada módulo N4 lazy ≤ 60 KiB gzip; zero violação estática nos arquivos N4', async (v) => {
    const lazy = medirModulosLazy().arquivos.filter((x) => /\/(n4t-|apps-ext|conexoes|config)/.test(x.arquivo));
    v.nota('modulos', lazy.map((x) => [x.arquivo, Math.round(x.gzip / 102.4) / 10]));
    for (const x of lazy) v.ok(x.gzip <= 60 * 1024, `${x.arquivo}: ${(x.gzip / 1024).toFixed(1)} KiB`);
    const viol = auditar().violacoes.filter((x) => /n4t|apps-ext|conexoes|config\.js|main\.js/.test(x.arquivo));
    v.ok(viol.length === 0, `violações estáticas N4: ${JSON.stringify(viol)}`);
  });

  v40Erros(rel, obs, 'admin');
  await ctx.close();

  // =========================================================================================
  // Membro (bia, usuario completo) e so_apps
  // =========================================================================================
  mundo.perfil = 'membro';
  ({ ctx, page, obs } = await contexto({ largura: 390, altura: 844 }));
  await entrar(page, 'bia');

  await rel.passo('TW-38.6', 'Membro em /config/agentes: conta pessoal por assinatura recebe 202; nada do time para gerir', async (v) => {
    await ir(page, '/config/agentes', '[data-acao="adicionar-conta"]');
    v.ok(await page.locator('[data-seg="escopo-conta"]').count() === 0, 'sem escolha de conta do time');
    v.ok(await page.locator('[aria-label="Regras por pessoa e agente"]').count() === 0, 'sem regras (só admin)');
    v.ok(await page.locator('[data-acao="importar-pasta"]').count() === 0, 'sem importar de pasta');
    await page.locator('[data-acao="adicionar-conta"]').click();
    const dlg = page.locator('dialog[open]').last();
    await dlg.locator('input[aria-label="Apelido"]').fill('Minha');
    await dlg.locator('[data-acao="dialogo-ok"]').click();
    await confirmarDesafio(page, { senha: cred.bia });
    await page.locator('[data-login]').waitFor();
    v.ok(obs.pedidos.some((p) => p.caminho === '/api/v1/config/agentes/contas' && p.metodo === 'POST') && mundo.log.some((l) => l.caminho === '/api/v1/config/agentes/contas' && l.metodo === 'POST' && l.status === 202), 'POST contas → 202');
  });

  await rel.passo('TW-61.1', 'Membro em /config/meu-uso-rede: só as próprias entidades, sem outros; Rede e firewall escondida e 403', async (v) => {
    const nav = await page.locator('[data-config-select] option:not([hidden])').evaluateAll((os) => os.map((o) => o.value));
    v.ok(nav.includes('meu-uso-rede') && !nav.includes('rede') && !nav.includes('pessoas') && !nav.includes('instalacao'), `seções do membro: ${nav}`);
    await ir(page, '/config/meu-uso-rede', 'canvas.n4t-grafico');
    const t = await page.locator('#vista-config').innerText();
    v.ok(t.includes('meu-app') && !t.includes('outros') && !t.includes('nucleo.service'), 'só itens da pessoa');
    await ir(page, '/config/rede');
    await esperar(400);
    v.ok(page.url().endsWith('/config/conta'), `/config/rede cai em conta (${page.url()})`);
    const st = await page.evaluate(async () => (await fetch('/api/v1/config/rede/portas')).status);
    v.ok(st === 403, `GET config/rede/portas → ${st}`);
    v.ok(await page.locator('#n4t-faixa-rede:not([hidden])').count() === 0, 'faixa W-138 não aparece para membro');
  });

  v40Erros(rel, obs, 'membro');
  await ctx.close();

  mundo.perfil = 'so_apps';
  ({ ctx, page, obs } = await contexto({ largura: 360, altura: 800 }));
  await entrar(page, 'bia');
  await rel.passo('TW-61.2', 'so_apps: nenhuma das 4 vistas de rede nem contas de agentes; rotas /rede/* e /config/rede/* → 403', async (v) => {
    await page.locator('#casca:not([hidden])').waitFor();
    await page.locator('#vista-apps').waitFor();
    // so_apps sempre abre em Apps; Configurações vem pela navegação do próprio portal (popstate).
    await page.evaluate(() => { history.pushState(null, '', '/config/conta'); dispatchEvent(new PopStateEvent('popstate')); });
    await page.locator('[data-config-select]').first().waitFor();
    const nav = await page.locator('[data-config-select] option:not([hidden])').evaluateAll((os) => os.map((o) => o.value));
    v.ok(!nav.includes('rede') && !nav.includes('meu-uso-rede') && !nav.includes('agentes'), `seções so_apps: ${nav}`);
    v.ok(await page.locator('[data-rede-no]').count() === 0, 'sem atalho de rede por máquina');
    const sts = await page.evaluate(async () => Promise.all(['/api/v1/rede/estado', '/api/v1/rede/uso', '/api/v1/config/rede', '/api/v1/config/agentes/contas'].map(async (u) => (await fetch(u)).status)));
    v.ok(sts.every((s) => s === 403), `status: ${sts}`);
    v.ok(await page.locator('#n4t-faixa-rede:not([hidden])').count() === 0, 'sem faixa');
  });
  v40Erros(rel, obs, 'so_apps');
  await ctx.close();

  // =========================================================================================
  // TW-40: responsividade, CSP, alvos e prints em 360/390/1440, claro e escuro
  // =========================================================================================
  const ROTAS = [
    ['apps-internos', '/apps/internos'], ['apps-publicados', '/apps/publicados'], ['apps-habilidades', '/apps/habilidades'], ['apps-biblioteca', '/apps/biblioteca'],
    ['conexoes-conectores', '/conexoes/conectores'], ['conexoes-integracoes', '/conexoes/integracoes'], ['conexoes-navegadores', '/conexoes/navegadores'], ['conexoes-chaves', '/conexoes/chaves'],
    ['conexoes-rede', '/conexoes/maquinas/no-estacao/rede'],
    ['config-agentes', '/config/agentes'], ['config-pessoas', '/config/pessoas'], ['config-avisos', '/config/avisos'], ['config-trabalho', '/config/trabalho'],
    ['config-ditado', '/config/ditado'], ['config-empresa', '/config/empresa'], ['config-instalacao', '/config/instalacao'], ['config-rede', '/config/rede'],
    ['config-atualizacoes', '/config/atualizacoes'], ['config-ajuda', '/config/ajuda'], ['config-conta', '/config/conta'],
    ['config-aparencia', '/config/aparencia'],
  ];
  for (const [w, hgt] of [[360, 800], [390, 844], [1440, 900]]) {
    for (const tema of ['light', 'dark']) {
      mundo.perfil = 'admin';
      mundo.resetar();
      ({ ctx, page, obs } = await contexto({ largura: w, altura: hgt, tema }));
      await entrar(page, 'ana');
      await rel.passo(`TW-40.${w}-${tema === 'light' ? 'claro' : 'escuro'}`, `${ROTAS.length} telas N4 em ${w}×${hgt} ${tema === 'light' ? 'claro' : 'escuro'}: 0 overflow, 0 CSP, alvos 40×40 no celular, texto limpo, prints`, async (v) => {
        const falhas = [];
        for (const [nome, rota] of ROTAS) {
          await ir(page, rota);
          await page.waitForFunction(() => !document.querySelector('.vista:not([hidden]) [data-estado="carregando"]'), null, { timeout: 10000 }).catch(() => {});
          await esperar(250);
          const m = await page.evaluate(medirPagina, w < 600 ? 40 : 0); // Mobile item 2 / W-4: 40×40
          if (m.overflow > 0) falhas.push(`${nome}: overflow ${m.overflow}px (${m.culpado})`);
          if (w < 600 && m.pequenos.length) falhas.push(`${nome}: alvos < 40×40 ${m.pequenos.join(', ')}`);
          if (m.vazado) falhas.push(`${nome}: texto vazado "${m.vazado}"`);
          if (await page.locator('.vista:not([hidden]) [data-estado="erro"]').count()) falhas.push(`${nome}: estado de erro`);
          await page.screenshot({ path: join(PRINTS, `${nome}-${w}-${tema === 'light' ? 'claro' : 'escuro'}.png`), fullPage: false });
        }
        v.nota('falhas', falhas);
        v.ok(falhas.length === 0, falhas.join(' | '));
        v.ok(obs.csp.length === 0, `violações CSP: ${JSON.stringify(obs.csp.slice(0, 3))}`);
        v.ok(obs.erros.length === 0, `erros de página: ${obs.erros.slice(0, 3).join(' | ')}`);
      });
      await ctx.close();
    }
  }

  // =========================================================================================
  // Aparência (v2): escolha guardada já vale no primeiro quadro (tema.js + css/lazy/config.css com
  // blocking=render), editor em Configurações › Aparência e volta ao padrão, em 360/390/1440 claro/escuro.
  // =========================================================================================
  for (const [w, hgt] of [[360, 800], [390, 844], [1440, 900]]) {
    for (const tema of ['light', 'dark']) {
      const nomeTema = tema === 'light' ? 'claro' : 'escuro';
      mundo.perfil = 'admin';
      mundo.resetar();
      ({ ctx, page, obs } = await contexto({ largura: w, altura: hgt, tema }));
      await ctx.addInitScript(() => {
        if (!localStorage.getItem('portal.aparencia') && !localStorage.getItem('teste.aparencia.semeada')) {
          localStorage.setItem('portal.aparencia', JSON.stringify({ paleta: 'grade', matiz: 165, cantos: 'retos', texto: 'grande' }));
          localStorage.setItem('teste.aparencia.semeada', '1');
        }
        requestAnimationFrame(() => {
          const cs = getComputedStyle(document.documentElement);
          window.__primeiroQuadro = { paleta: document.documentElement.dataset.paleta || '', marca: cs.getPropertyValue('--marca').trim(), raio: cs.getPropertyValue('--raio-2').trim() };
        });
      });
      await entrar(page, 'ana');
      await rel.passo(`TW-AP.${w}-${nomeTema}`, `Aparência em ${w}×${hgt} ${nomeTema}: Grade 165° no primeiro quadro, editor sem overflow, voltar ao padrão`, async (v) => {
        await ir(page, '/config/aparencia', '[data-paleta-config]');
        const pq = await page.evaluate(() => window.__primeiroQuadro);
        v.ok(pq && pq.paleta === 'grade' && /oklch\(0\.47 0\.2 165\)|oklch\(.*165/.test(pq.marca) && pq.raio === '8px', `primeiro quadro: ${JSON.stringify(pq)}`);
        v.ok(await page.locator('link[rel="stylesheet"][href$="/css/lazy/config.css"]').count() === 1, 'um só link do CSS da Aparência (tema.js e config.js não duplicam)');
        v.ok(await page.locator('[data-paleta-config="grade"][aria-pressed="true"]').count() === 1, 'Grade marcada');
        v.ok(await page.locator('[data-matiz-config="165"][aria-pressed="true"]').count() === 1, 'Esmeralda marcada');
        await page.locator('[data-matiz-config="30"]').click();
        const depois = await page.evaluate(() => ({ m: document.documentElement.dataset.matiz, marca: getComputedStyle(document.documentElement).getPropertyValue('--marca').trim(), ls: JSON.parse(localStorage.getItem('portal.aparencia')) }));
        v.ok(depois.m === '30' && /30\)$/.test(depois.marca) && depois.ls.matiz === 30, `matiz 30: ${JSON.stringify(depois)}`);
        await esperar(150);
        const m = await page.evaluate(medirPagina, w < 600 ? 40 : 0);
        v.ok(m.overflow <= 0, `overflow ${m.overflow}px (${m.culpado})`);
        v.ok(w >= 600 || m.pequenos.length === 0, `alvos < 40×40: ${m.pequenos.join(', ')}`);
        v.ok(!m.vazado, `texto vazado ${m.vazado}`);
        await page.screenshot({ path: join(PRINTS, `aparencia-grade-${w}-${nomeTema}.png`), fullPage: true });
        await page.locator('[data-acao="aparencia-padrao"]').click();
        const fim = await page.evaluate(() => ({ p: document.documentElement.dataset.paleta, ls: localStorage.getItem('portal.aparencia') }));
        v.ok(fim.p === 'grade' && fim.ls === null, `voltar ao padrão: ${JSON.stringify(fim)}`);
        await page.reload();
        await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
        const rec = await page.evaluate(() => ({ p: document.documentElement.dataset.paleta || '', links: document.querySelectorAll('link[rel="stylesheet"][href$="/css/lazy/config.css"]').length }));
        v.ok(rec.p === '' && rec.links === 1, `recarregado sem escolha (Grade pelo :not([data-paleta]), CSS ligado): ${JSON.stringify(rec)}`);
        const marcaPadrao = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--marca').trim());
        v.ok(/268\)$/.test(marcaPadrao), `marca padrão Ultramar: ${marcaPadrao}`);
        await page.screenshot({ path: join(PRINTS, `aparencia-padrao-${w}-${nomeTema}.png`), fullPage: true });
        v.ok(obs.csp.length === 0, `violações CSP: ${JSON.stringify(obs.csp.slice(0, 3))}`);
        v.ok(obs.erros.length === 0, `erros de página: ${obs.erros.slice(0, 3).join(' | ')}`);
      });
      await ctx.close();
    }
  }

  await nav.close();
  await sim.fechar();
  const ok = rel.gravar();
  process.exit(ok ? 0 : 1);

  function v40Erros(r, o, quem) {
    r.passo(`TW-40.csp-${quem}`, `0 CSP e 0 erro de página no fluxo de ${quem}`, async (v) => {
      v.ok(o.csp.length === 0, `CSP: ${JSON.stringify(o.csp.slice(0, 3))}`);
      v.ok(o.erros.length === 0, `erros: ${o.erros.slice(0, 3).join(' | ')}`);
      // Desafio com acao_codigo ou alvo diferente do que a rota do Rust monta (mundo N4).
      v.ok(mundo.divergencias.length === 0, `desafio ou pedido fora do esquema: ${JSON.stringify(mundo.divergencias.slice(0, 20))}`);
    });
  }
}

principal().catch((e) => { console.error(e); process.exit(2); });
