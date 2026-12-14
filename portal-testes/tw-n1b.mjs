#!/usr/bin/env node
// Suíte Playwright N1b (TW-17..TW-22) contra o servidor real (`servico` + `motor`).
// Mesma interface de linha de comando de `portal-testes/e2e-n1.mjs`.
//
// Uso:
//   node portal-testes/tw-n1b.mjs --pilha pilha.json --saida /tmp/tw-n1b
//   node portal-testes/tw-n1b.mjs --alvo http://127.0.0.1:8080 --senha-adm <arq> --senha-comum <arq> \
//        [--pessoa-adm ana] [--pessoa-comum bia] [--no <id>] [--ca <ca.pem>] --saida /tmp/tw-n1b [--so TW-17,TW-22]

import { createRequire } from 'node:module';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { configurar, spkiDoAlvo } from './e2e-n1.mjs';

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

async function carregarPlaywright() {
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
  throw new Error(`Playwright não encontrado (${erros.join('; ')}).`);
}

function monitor() {
  window.__csp = [];
  window.__estilos = [];
  document.addEventListener('securitypolicyviolation', (e) => {
    window.__csp.push({ diretiva: e.violatedDirective, bloqueado: e.blockedURI });
  }, true);
  const orig = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (nome, valor) {
    if (String(nome).toLowerCase() === 'style') window.__estilos.push(this.tagName);
    return orig.call(this, nome, valor);
  };
}

function medirLayout(comAlvos) {
  const de = document.documentElement;
  const r = { overflow: de.scrollWidth - de.clientWidth, menorFonte: Infinity, fonteEl: '', alvos: [] };
  const visivel = (el) => {
    if (el.checkVisibility && !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
    const b = el.getBoundingClientRect();
    return b.width > 0 && b.height > 0;
  };
  const desc = (el) => `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}`;
  const SEL = 'button, a[href], input:not([type="hidden"]), select, textarea, summary, [role="button"], [role="tab"], [role="menuitem"]';
  for (const el of document.body.querySelectorAll('*')) {
    if (!visivel(el)) continue;
    if ([...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())) {
      const fs = parseFloat(getComputedStyle(el).fontSize);
      if (fs < r.menorFonte) { r.menorFonte = fs; r.fonteEl = desc(el); }
    }
    if (comAlvos && el.matches(SEL) && !(el.tagName === 'A' && el.closest('p, li'))) {
      const b = el.getBoundingClientRect();
      if (b.width < 39.5 || b.height < 39.5) r.alvos.push(`${desc(el)} ${Math.round(b.width)}×${Math.round(b.height)}`);
    }
  }
  r.alvos = r.alvos.slice(0, 12);
  return r;
}

async function principal() {
  const cfg = configurar();
  mkdirSync(cfg.saida, { recursive: true });
  const pw = await carregarPlaywright();
  const lanc = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) lanc.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  if (cfg.https) {
    const spki = await spkiDoAlvo(cfg);
    lanc.args = [`--ignore-certificate-errors-spki-list=${spki}`];
  }
  const nav = await pw.chromium.launch(lanc);
  const ACEITOS_LOGIN = [{ status: 401, re: /^\/api\/v1\/sessao-web\/(atual|entrar)$/ }];
  const passos = [];

  async function contexto({ largura = 1440, altura = 900, tema = 'claro', aceitar = ACEITOS_LOGIN } = {}) {
    const movel = largura <= 430;
    const ctx = await nav.newContext({
      viewport: { width: largura, height: altura },
      colorScheme: tema === 'escuro' ? 'dark' : 'light',
      isMobile: movel,
      hasTouch: movel,
      deviceScaleFactor: movel ? 2 : 1,
      baseURL: cfg.alvo,
      locale: 'pt-BR',
      ignoreHTTPSErrors: false,
    });
    await ctx.addInitScript(monitor);
    const page = await ctx.newPage();
    const obs = { console: [], rede: [], falhas: [], externas: [] };
    const aceito = (s, u) => aceitar.some((a) => (typeof a === 'number' ? a === s : a.status === s && a.re.test(u)));
    page.on('console', (m) => {
      if (m.type() !== 'error') return;
      const st = /status of (\d{3})/.exec(m.text());
      if (st && aceitar.some((a) => (typeof a === 'number' ? a : a.status) === Number(st[1]))) return;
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
      if (/ERR_ABORTED/.test(t) && ['fetch', 'xhr', 'document', 'eventsource'].includes(r.resourceType())) return;
      obs.falhas.push(`${t} ${r.url().replace(cfg.alvo, '')}`);
    });
    const conferir = async (v, rot) => {
      const m = await page.evaluate(() => ({ csp: window.__csp || [], estilos: window.__estilos || [] })).catch(() => ({ csp: [], estilos: [] }));
      v.ok(m.csp.length === 0, `${rot}: CSP ${JSON.stringify(m.csp)}`);
      v.ok(m.estilos.length === 0, `${rot}: style= ${m.estilos.join(',')}`);
      v.ok(obs.console.length === 0, `${rot}: console ${obs.console.slice(0, 3).join(' | ')}`);
      v.ok(obs.rede.length === 0, `${rot}: rede ${obs.rede.slice(0, 3).join(' | ')}`);
      v.ok(obs.falhas.length === 0, `${rot}: falhas ${obs.falhas.slice(0, 3).join(' | ')}`);
      v.ok(obs.externas.length === 0, `${rot}: externas ${obs.externas.slice(0, 3).join(' | ')}`);
    };
    return { ctx, page, obs, conferir };
  }

  async function entrar(page, pessoa, senha) {
    await page.goto('/');
    const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
    await form.waitFor({ timeout: 10000 });
    await form.locator('input[name="pessoa"]').fill(pessoa);
    await form.locator('input[name="senha"]').fill(senha);
    await form.locator('button[type="submit"]').click();
    await page.locator('#casca:not([hidden])').waitFor({ timeout: 10000 });
  }

  async function rodar(id, nome, fn) {
    if (cfg.so.length && !cfg.so.includes(id)) return;
    const t0 = Date.now();
    const checks = [];
    const v = {
      ok(cond, msg) {
        checks.push({ ok: !!cond, msg });
        if (!cond) throw new Error(msg);
      },
    };
    let ok = true;
    let erro = null;
    try {
      await fn(v);
    } catch (e) {
      ok = false;
      erro = String(e && e.message ? e.message : e);
    }
    const r = { id, nome, ok, tempo_ms: Date.now() - t0, verificacoes: checks.length, erro };
    passos.push(r);
    console.log(`${ok ? 'PASS' : 'FAIL'} ${id} ${nome} (${r.tempo_ms} ms)${erro ? ` — ${erro}` : ''}`);
  }

  try {
    await rodar('TW-17', 'marca CorpPane, barra 2 linhas, 9 áreas + Configurações e Ctrl K', async (v) => {
      const a = await contexto({ largura: 1440, altura: 900 });
      try {
        await entrar(a.page, cfg.pessoaAdm, cfg.senhaAdm);
        v.ok((await a.page.title()) === 'CorpPane', `title: ${await a.page.title()}`);
        v.ok((await a.page.locator('#marca .marca-nome').innerText()).trim() === 'CorpPane', 'wordmark CorpPane');
        for (const id of ['aba-caixa', 'aba-porti', 'aba-subir', 'aba-conversas', 'aba-equipe', 'aba-agenda', 'aba-arquivos', 'aba-apps', 'aba-conexoes', 'aba-config']) {
          v.ok(await a.page.locator(`#${id}`).isVisible(), `#${id} visível em 1440px`);
        }
        await a.page.keyboard.press('Control+K');
        const dlg = a.page.locator('dialog.busca[open]');
        await dlg.waitFor({ timeout: 4000 });
        v.ok((await dlg.locator('.busca-grupo h3').count()) >= 2, 'grupos na paleta Ctrl K');
        await a.page.keyboard.press('Escape');
        await a.page.locator('#bt-nos-topo').click();
        await a.page.locator('#pop-maquinas:not([hidden])').waitFor({ timeout: 4000 });
        await a.page.keyboard.press('Escape');
        await a.conferir(v, 'TW-17 desktop');
      } finally {
        await a.ctx.close();
      }
      const m = await contexto({ largura: 390, altura: 844 });
      try {
        await entrar(m.page, cfg.pessoaAdm, cfg.senhaAdm);
        const hTopo = await m.page.evaluate(() => document.querySelector('.topo').getBoundingClientRect().height);
        v.ok(hTopo <= 56, `topo móvel ${Math.round(hTopo)}px ≤ 56px`);
        await m.page.locator('#bt-mob-menu').click();
        await m.page.locator('#rail.gaveta-aberta').waitFor({ timeout: 4000 });
        await m.page.keyboard.press('Escape');
        await m.page.locator('#bt-mob-abas').click();
        await m.page.locator('#folha-abas:not([hidden])').waitFor({ timeout: 4000 });
        await m.page.keyboard.press('Escape');
        await m.conferir(v, 'TW-17 móvel');
      } finally {
        await m.ctx.close();
      }
    });

    await rodar('TW-18', 'Caixa: compositor inline envia pedido real, Trabalhando agora e 6 sub-vistas', async (v) => {
      const a = await contexto({ largura: 1440, altura: 900 });
      try {
        await entrar(a.page, cfg.pessoaAdm, cfg.senhaAdm);
        await a.page.locator('#compor-texto').waitFor({ timeout: 8000 });
        await a.page.locator('#vista-caixa [data-acao="compor-opcoes"]').click();
        await a.page.locator('#vista-caixa [data-pasta]').first().waitFor({ timeout: 8000 });
        await a.page.locator('#vista-caixa [data-pasta]').first().click();
        v.ok((await a.page.locator('#vista-caixa select[name="modo"]').inputValue()) === 'pergunta_sempre', 'modo padrão pergunta_sempre');
        await a.page.locator('#compor-texto').fill('Teste TW-18 da Caixa');
        await a.page.locator('#vista-caixa [data-acao="mandar-pedido"]').click();
        await a.page.locator('#conversa:not([hidden]) .linha-tempo:not([aria-busy])').waitFor({ timeout: 15000 });
        v.ok((await a.page.locator('#vista-caixa .sub-aba').count()) === 6, '6 sub-vistas na Caixa');
        await a.conferir(v, 'TW-18');
      } finally {
        await a.ctx.close();
      }
    });

    await rodar('TW-19', 'Por ti: 6 sub-vistas e estados vazios honestos', async (v) => {
      const a = await contexto({ largura: 1440, altura: 900 });
      try {
        await entrar(a.page, cfg.pessoaAdm, cfg.senhaAdm);
        await a.page.locator('#aba-porti').click();
        v.ok((await a.page.locator('#vista-porti .sub-aba').count()) === 6, '6 sub-vistas em Por ti');
        await a.page.locator('#vista-porti [data-subvista="duvidas"]').click();
        await a.page.locator('#vista-porti .permissao, #vista-porti .vazio, #vista-porti .em-breve').first().waitFor({ timeout: 4000 });
        await a.page.locator('#vista-porti [data-subvista="avisos"]').click();
        await a.page.locator('#vista-porti .vazio, #vista-porti .em-breve').first().waitFor({ timeout: 4000 });
        await a.conferir(v, 'TW-19');
      } finally {
        await a.ctx.close();
      }
    });

    await rodar('TW-20', 'Conversas: 4 sub-vistas, filtros e abas internas da conversa', async (v) => {
      const a = await contexto({ largura: 1440, altura: 900 });
      try {
        await entrar(a.page, cfg.pessoaAdm, cfg.senhaAdm);
        await a.page.locator('#aba-conversas').click();
        v.ok((await a.page.locator('#vista-conversas .sub-aba').count()) === 4, '4 sub-vistas em Conversas');
        const c = a.page.locator('#vista-conversas .cartao-sessao').first();
        if (await c.count()) {
          await c.click();
          await a.page.locator('#conversa:not([hidden]) .cvp-vistas').waitFor({ timeout: 8000 });
          for (const sub of ['mudancas', 'pasta', 'terminal', 'conversa']) {
            await a.page.locator(`#conversa [data-cvp-vista="${sub}"]`).click();
          }
        }
        await a.conferir(v, 'TW-20');
      } finally {
        await a.ctx.close();
      }
    });

    await rodar('TW-21', 'Conexões › Servidores e pareamento (S-22), áreas do roteiro e Configurações › Conta', async (v) => {
      const a = await contexto({ largura: 1440, altura: 900 });
      try {
        await entrar(a.page, cfg.pessoaAdm, cfg.senhaAdm);
        await a.page.locator('#aba-conexoes').click();
        await a.page.locator('#vista-conexoes [data-subvista="servidores"][aria-selected="true"]').waitFor({ timeout: 8000 });
        await a.page.goto(new URL('/conexoes/servidores/parear', a.page.url()).href);
        await a.page.locator('#vista-conexoes .cx-resumo').waitFor({ timeout: 8000 });
        // Cada sub-vista (lazy/n4t-conexoes.js) desenha no corpo `.n4t-corpo` um de três estados do
        // Recurso: esqueleto `[data-estado="carregando"]`, erro `.cartao.n4t-erro` ou o conteúdo. O
        // conteúdo conta só quando traz cartão/tabela real OU o vazio declarado da própria tela
        // (`.cartao.n4t-vazio` ou o `p.apoio` "Nenhum…" da seção); a faixa fixa de Chaves e o
        // cabeçalho não contam, porque aparecem antes de carregar.
        const corpo = '#vista-conexoes .n4t-corpo';
        const carregado = {
          navegadores: `${corpo} section[aria-label="Navegadores dos funcionários"] .orq-card, ${corpo} section[aria-label="Navegadores dos funcionários"] > p.apoio`,
          conectores: `${corpo} [aria-label="Conectores e níveis"] .n4t-tabela, ${corpo} .cartao.n4t-vazio`,
          integracoes: `${corpo} section[aria-label="Integrações da equipe"] .orq-card, ${corpo} section[aria-label="Integrações da equipe"] > p.apoio`,
          chaves: `${corpo} .n4t-grade .orq-card, ${corpo} .cartao.n4t-vazio`,
        };
        for (const sub of ['navegadores', 'conectores', 'integracoes', 'chaves']) {
          await a.page.locator(`#vista-conexoes [data-subvista="${sub}"]`).click();
          await a.page.locator(`${carregado[sub]}, ${corpo} .n4t-erro`).first().waitFor({ timeout: 8000 });
          const erro = a.page.locator(`${corpo} .n4t-erro`);
          const nErro = await erro.count();
          v.ok(nErro === 0, `Conexões › ${sub}: tela de erro ${nErro ? JSON.stringify(((await erro.first().textContent()) || '').trim().slice(0, 160)) : ''}`);
          v.ok((await a.page.locator(carregado[sub]).count()) > 0, `Conexões › ${sub}: sem conteúdo nem vazio declarado`);
        }
        for (const area of ['subir', 'equipe', 'agenda', 'navegador', 'apps']) {
          await a.page.locator(`#aba-${area}`).click();
          await a.page.locator(`#vista-${area} .orq-card, #vista-${area} .agente-cartao, #vista-${area} .sub-aba, #vista-${area} .vazio, #vista-${area} .em-breve`).first().waitFor({ timeout: 4000 });
        }
        await a.page.locator('#aba-config').click();
        await a.page.locator('#vista-config [data-tema-config="escuro"]').click();
        v.ok((await a.page.evaluate(() => document.documentElement.getAttribute('data-tema'))) === 'escuro', 'tema escuro aplicado em Configurações › Conta');
        await a.page.locator('#vista-config [data-tema-config="claro"]').click();
        await a.conferir(v, 'TW-21');
      } finally {
        await a.ctx.close();
      }
    });

    await rodar('TW-22', 'matriz visual 1440×900, 390×844 e 360×800 claro/escuro com capturas', async (v) => {
      const matriz = [[1440, 900], [390, 844], [360, 800]];
      const telas = [
        ['caixa', '/caixa'],
        ['porti', '/por-ti'],
        ['conversas', '/conversas'],
        ['conexoes', '/conexoes/servidores'],
        ['config', '/config/conta'],
      ];
      for (const [w, h] of matriz) {
        for (const tema of ['claro', 'escuro']) {
          const x = await contexto({ largura: w, altura: h, tema });
          try {
            await entrar(x.page, cfg.pessoaAdm, cfg.senhaAdm);
            for (const [nome, rota] of telas) {
              await x.page.goto(rota);
              await x.page.locator('#casca:not([hidden])').waitFor({ timeout: 8000 });
              await esperar(250);
              const m = await x.page.evaluate(medirLayout, w <= 430);
              v.ok(m.overflow <= 0, `${nome} ${w}x${h} ${tema}: overflow ${m.overflow}px`);
              v.ok(m.menorFonte >= 13, `${nome} ${w}x${h} ${tema}: menor fonte ${m.menorFonte}px (${m.fonteEl})`);
              if (w <= 430) v.ok(m.alvos.length === 0, `${nome} ${w}x${h} ${tema}: alvos < 40px ${m.alvos.join(', ')}`);
              await x.page.screenshot({ path: join(cfg.saida, `tw22-${nome}-${w}x${h}-${tema}.png`), fullPage: false, caret: 'initial' });
            }
            await x.conferir(v, `TW-22 ${w}x${h} ${tema}`);
          } finally {
            await x.ctx.close();
          }
        }
      }
    });
  } finally {
    await nav.close();
  }

  const ok = passos.every((p) => p.ok);
  writeFileSync(join(cfg.saida, 'relatorio.json'), JSON.stringify({ alvo: cfg.alvo, ok, passos }, null, 2) + '\n');
  console.log(JSON.stringify({ ok, total: passos.length, passou: passos.filter((p) => p.ok).length }));
  process.exit(ok ? 0 : 1);
}

principal().catch((e) => {
  console.error(e);
  process.exit(2);
});
