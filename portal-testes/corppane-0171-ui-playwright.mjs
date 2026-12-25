#!/usr/bin/env node
// CorpPane 0.17.1 Frente D (P0 + P1 + P2 leves) · Prova real Playwright.
// Valida desktop (1440×900) e mobile (360×800, 390×844, 430×932) nos temas claro e escuro:
// - 0 overflow-x, 0 style inline, 0 violações CSP, 0 erros JS, 0 respostas HTTP >= 400 inesperadas
// - Alvos de toque >= 40 px em todos os novos controles em 360-430 px
// - Bricolage Grotesque preservada em --f-titulo
// - #4 Aparência padrão da empresa no login (#acesso) + admin em /config/empresa + Seguir padrão da empresa
// - #6 Por ti › Esperando teu ok + veto de Concluídas + badge "1 esperando" na mãe
// - #7 Selo de acesso total herdado (topo desktop/mobile, folha filha, mini-selo delegado)
// - #3 Topo compacto numa linha no desktop (>= 621px) sem Compartilhar + preservação mobile (<= 620px)
// - #5 Texto do chat P|M|G|GG no #menu-pessoa (18px desktop / 19px mobile em 360px com código + tabela, 0 overflow)
// - #2 "Lembrar…" via botão ⋯ (>= 40px) + diálogo 5 presets + grupo Com lembrete
// - #1 Narrador Web Speech (botão turno, Ler tudo no ⋯, barra de controles >= 40px, .codigo-bloco ignorado)
// - #8b Regressão real de F5: fechar arquivo na Mesa limpa URL e reload não reabre o arquivo
//
// Uso: node portal-testes/corppane-0171-ui-playwright.mjs [--saida /tmp/corppane-0171-ui-prints]

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/corppane-0171-ui-prints';
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback require */ }
  return createRequire(import.meta.url)('playwright');
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
let falhas = 0;
let total = 0;
function conferir(ok, msg) {
  total++;
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const sim = criarServidorN3a();
const alvo = await sim.escutar();
const senha = sim.credenciais.senha;

// Configura cenários ricos no mundo simulado
await fetch(`${alvo}/_sim/cenario`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ nome: 'multi_agente' }),
});

// Ajusta sessões no mundo para cobrir #6, #7, #3, #1, #5
const sMae = sim.mundo.sessoes.get('s-eq-mae');
const sFilha = sim.mundo.sessoes.get('s-eq-front');
if (sMae) {
  // Deixa apenas 1 delegado esperando (sem trabalhando/erro) para provar badge "1 esperando" em --vez
  const origEquipe = sim.mundo.equipeDaSessao.bind(sim.mundo);
  sim.mundo.equipeDaSessao = (s) => {
    if (s && s.sessao === 's-eq-mae') {
      return {
        mae: null,
        delegados: [
          {
            sessao: 's-eq-front',
            slug: 'front-ui',
            nome: 'Frontend UI',
            tipo: 'repasse',
            papel: 'delegado',
            estado: 'esperando',
            superada: false,
            parecer: '',
            assunto: 'Aguardando ok da Frente D',
            plano_passo: 3,
            plano_total: 4,
            plano_titulo: 'Revisão mobile 360px',
            agora_faz: 'Pronto para validar',
            cobrancas: 0,
            mae_titulo: 'Coordenação CorpPane 0.17.1',
            nivel: 1,
            modo_classe: 'sem_permissao',
            modo_herdado: true,
          },
        ],
      };
    }
    if (s && s.sessao === 's-eq-front') {
      return {
        mae: { sessao: 's-eq-mae', slug: 'coordena', nome: 'Chefe', titulo: 'Coordenação CorpPane 0.17.1' },
        delegados: [],
      };
    }
    return origEquipe(s);
  };
  sMae.titulo = 'Coordenação CorpPane 0.17.1';
  sMae.pasta = '/srv/projetos/exemplo';
  sMae.estado = 'livre';
  for (const ev of sim.mundo.eventos) {
    if (ev.sessao === 's-eq-mae' && ev.nome === 'sessao.aberta' && ev.dados) {
      Object.assign(ev.dados, { titulo: sMae.titulo, pasta: sMae.pasta, estado: sMae.estado });
    }
  }
}

if (sFilha) {
  sFilha.titulo = 'Frente D · UI 0.17.1 aguardando aprovação final';
  sFilha.estado = 'fechada';
  sFilha.pasta = '/srv/projetos/exemplo';
  sFilha.modo = { id: 'bypass', nome: 'Acesso total', classe: 'sem_permissao' };
  sFilha.modo_herdado_de = {
    sessao: 's-eq-mae',
    slug: 'coordena',
    titulo: 'Coordenação CorpPane 0.17.1 com título comprido para truncar no celular',
  };
  sFilha.orq = {
    esperando_ok: true,
    motivo_espera: 'subir',
    mae_id: 4127,
    mae_titulo: 'Coordenação CorpPane 0.17.1',
    origem: { tipo: 'conversa', id: 's-eq-mae', titulo: 'Coordenação CorpPane 0.17.1', slug: 'coordena' },
  };
  for (const ev of sim.mundo.eventos) {
    if (ev.sessao === 's-eq-front' && ev.nome === 'sessao.aberta' && ev.dados) {
      Object.assign(ev.dados, {
        titulo: sFilha.titulo,
        pasta: sFilha.pasta,
        estado: sFilha.estado,
        modo: sFilha.modo,
        modo_herdado_de: sFilha.modo_herdado_de,
        orq: sFilha.orq,
      });
    }
  }
}

// Injeta prosa com texto longo + bloco de código + tabela larga na s-eq-mae para testar #1 (Narrador) e #5 (19px sem overflow)
await fetch(`${alvo}/_sim/evento`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    sessao: 's-eq-mae',
    nome: 'mensagem.pedaco',
    dados: {
      de: 'agente',
      mensagem: 'm-0171-narrador',
      texto: 'Frente D implementada com segurança e zero bytes extras na Faixa 1. Todos os controles foram calibrados para desktop e celular.\n\n```js\nconst naoFalarEsteCodigo = "SEGREDO_CODIGO_NAO_LIDO_0171_LONG_IDENTIFIER_WITHOUT_SPACES_FOR_OVERFLOW_CHECK";\n```\n\n| Item | Pacote | Estado | Observação técnica longa |\n|---|---|---|---|\n| Faixa 1 | main.js | OK | Saldo líquido negativo |\n| Narrador | n3a-narrador.js | OK | Web Speech local pt-BR |',
    },
  }),
});

const { chromium } = await carregarPlaywright();
const navegador = await chromium.launch();

async function abrirCtx(largura, altura, tema) {
  const movel = largura <= 430;
  const ctx = await navegador.newContext({
    baseURL: alvo,
    viewport: { width: largura, height: altura },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: movel,
    isMobile: movel,
  });
  const page = await ctx.newPage();
  const csp = [];
  const erros = [];
  const httpRuim = [];
  await page.exposeFunction('__csp0171', (v) => csp.push(v));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      try { window.__csp0171({ diretiva: e.violatedDirective, bloqueado: e.blockedURI }); } catch { /* */ }
    }, true);
    window.__styleTraces = [];
    const origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function setAttrSpy(k, v) {
      if (String(k).toLowerCase() === 'style') {
        window.__styleTraces.push(`${this.tagName}.${this.className}=${JSON.stringify(v)}@${(new Error().stack || '').split('\n').slice(1, 4).join(' | ')}`);
      }
      return origSetAttr.call(this, k, v);
    };
    // Mock determinístico da Web Speech API no navegador (zero TTS no servidor)
    window.__falaReg = { faladas: [], canceladas: 0, pausadas: 0, retomadas: 0 };
    class FakeUtterance {
      constructor(texto) {
        this.text = texto;
        this.lang = '';
        this.rate = 1;
        this.voice = null;
        this.onend = null;
        this.onerror = null;
      }
    }
    window.SpeechSynthesisUtterance = FakeUtterance;
    const synthMock = {
      paused: false,
      speaking: false,
      getVoices: () => [
        { lang: 'en-US', localService: true, name: 'English' },
        { lang: 'pt-BR', localService: true, name: 'Português Local' },
      ],
      speak(u) {
        this.speaking = true;
        this.paused = false;
        window.__falaReg.faladas.push({ text: u.text, lang: u.lang, rate: u.rate, voice: u.voice && u.voice.name });
      },
      cancel() {
        this.speaking = false;
        this.paused = false;
        window.__falaReg.canceladas++;
      },
      pause() {
        this.paused = true;
        window.__falaReg.pausadas++;
      },
      resume() {
        this.paused = false;
        window.__falaReg.retomadas++;
      },
    };
    try {
      Object.defineProperty(window, 'speechSynthesis', { value: synthMock, configurable: true });
    } catch { /* ignora */ }
  });
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  page.on('response', (resp) => {
    const st = resp.status();
    const u = resp.url();
    // 401 no /api/v1/sessao-web/atual antes do login é esperado
    if (st >= 400 && !(st === 401 && u.includes('/api/v1/sessao-web/atual'))) {
      httpRuim.push(`${st} ${u}`);
    }
  });
  return { ctx, page, csp, erros, httpRuim };
}

async function auditarTela(page, rotulo, movel, seletoresToque = []) {
  const m = await page.evaluate(({ isMovel, sels }) => {
    const overflow = Math.max(0, Math.round(document.documentElement.scrollWidth - window.innerWidth));
    const comStyleEls = [...document.querySelectorAll('[style]')]
      .filter((el) => (el.getAttribute('style') || '').trim().length > 0)
      .map((el) => `${el.tagName.toLowerCase()}.${el.className || ''}(${el.getAttribute('style')})`);
    const traces = (window.__styleTraces || []).slice(0, 3);
    const fonteTit = getComputedStyle(document.documentElement).getPropertyValue('--f-titulo').trim();
    const pequenos = [];
    if (isMovel && sels.length) {
      for (const s of sels) {
        for (const el of document.querySelectorAll(s)) {
          const r = el.getBoundingClientRect();
          if (r.width === 0 || r.height === 0) continue;
          const st = getComputedStyle(el);
          if (st.display === 'none' || st.visibility === 'hidden') continue;
          if (r.height < 39.5 || r.width < 39.5) {
            pequenos.push(`${s}(${Math.round(r.width)}x${Math.round(r.height)})`);
          }
        }
      }
    }
    return { overflow, comStyle: comStyleEls.length, comStyleEls: comStyleEls.slice(0, 6), traces, fonteTit, pequenos };
  }, { isMovel: movel, sels: seletoresToque });
  conferir(m.overflow === 0, `${rotulo}: overflow-x === 0 (medido: ${m.overflow})`);
  conferir(m.comStyle === 0, `${rotulo}: 0 style inline${m.comStyle ? ` (${m.comStyleEls.join(', ')} | ${m.traces.join(' ; ')})` : ''}`);
  conferir(/Bricolage Grotesque/i.test(m.fonteTit), `${rotulo}: --f-titulo mantém Bricolage Grotesque (${m.fonteTit})`);
  if (movel && seletoresToque.length) {
    conferir(m.pequenos.length === 0, `${rotulo}: alvos >= 40 px (${m.pequenos.join(', ') || 'ok'})`);
  }
  return m;
}

async function entrar(page, tema) {
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  await page.evaluate((t) => {
    document.documentElement.setAttribute('data-tema', t);
  }, tema);
}

// Matriz: desktop 1440×900 + mobile 360×800, 390×844, 430×932 × claro e escuro
const MATRIZ = [
  [1440, 900, 'claro', true],
  [1440, 900, 'escuro', true],
  [360, 800, 'claro', true],
  [360, 800, 'escuro', true],
  [390, 844, 'claro', false],
  [390, 844, 'escuro', false],
  [430, 932, 'claro', false],
  [430, 932, 'escuro', false],
];

for (const [w, h, tema, tirarPrint] of MATRIZ) {
  const rot = `${w}x${h}-${tema}`;
  const movel = w <= 430;
  // Reinicia aparência padrão da empresa para "noturno" antes da tela de login #acesso
  sim.mundo.aparenciaEmpresa = { paleta: 'noturno', matiz: null, versao: 2 };
  // Limpa lembretes anteriores da s-eq-mae
  sim.mundo.lembretesPorSessao.delete('s-eq-mae');
  if (sMae && sMae.orq) sMae.orq.lembrete = null;

  const { ctx, page, csp, erros, httpRuim } = await abrirCtx(w, h, tema);
  try {
    // 1. #4 Aparência padrão da empresa na tela de entrar #acesso (antes de logar)
    await page.goto('/');
    await page.locator('#acesso:not([hidden])').waitFor({ timeout: 15000 });
    await page.waitForFunction(() => document.documentElement.getAttribute('data-paleta') === 'noturno', null, { timeout: 8000 });
    conferir((await page.evaluate(() => document.documentElement.getAttribute('data-paleta'))) === 'noturno',
      `${rot}: #4 tela #acesso aplicou paleta padrão da empresa (noturno)`);
    await auditarTela(page, `${rot} [#acesso]`, movel);
    if (tirarPrint) await page.screenshot({ path: join(SAIDA, `01-acesso-${rot}.png`), fullPage: false });

    // Login e voltar aparência da empresa para grade via tela admin (em 1440 claro / 360 escuro)
    await entrar(page, tema);
    // Garante que melhorias lazy (n3a-pwa) já bootaram
    await page.waitForFunction(() => Boolean(document.querySelector('#menu-pessoa .menu-texto-chat')), null, { timeout: 10000 });

    if (tirarPrint) {
      await page.goto('/config/empresa');
      await page.locator('[data-aparencia-empresa="ok"]').waitFor({ timeout: 25000 });
      const nPaletasEmp = await page.locator('[data-aparencia-empresa="ok"] button[data-empresa-paleta]').count();
      conferir(nPaletasEmp === 10, `${rot}: #4 admin vê 10 paletas em Aparência padrão da empresa (${nPaletasEmp})`);
      await page.locator('[data-aparencia-empresa="ok"] button[data-empresa-paleta="grade"]').click();
      await page.locator('[data-acao="salvar-aparencia-empresa"]').click();
      await esperar(250);
      await auditarTela(page, `${rot} [config/empresa]`, movel, ['[data-acao="salvar-aparencia-empresa"]']);
    } else {
      sim.mundo.aparenciaEmpresa = { paleta: 'grade', matiz: 268, versao: 3 };
    }

    // 2. #6 Por ti › Tudo: seção "Esperando teu ok"
    await page.goto('/por-ti');
    await page.locator('[data-secao-porti="esperando-ok"]').waitFor({ timeout: 25000 });
    const nCardsOk = await page.locator('[data-secao-porti="esperando-ok"] .n3a-ok-card').count();
    conferir(nCardsOk >= 2, `${rot}: #6 Por ti › Tudo mostra "Esperando teu ok" (${nCardsOk} itens)`);
    await auditarTela(page, `${rot} [Por ti › Esperando ok]`, movel, ['[data-secao-porti="esperando-ok"] .n3a-ok-acoes .botao']);
    if (tirarPrint) await page.screenshot({ path: join(SAIDA, `02-porti-esperando-ok-${rot}.png`), fullPage: false });

    // 3. #6 Conversas: s-eq-front (fechada + esperando_ok) vetada de Concluídas e visível em Ativas
    await page.goto('/conversas');
    await page.waitForFunction(() => Boolean(document.querySelector('#menu-pessoa .menu-texto-chat')), null, { timeout: 25000 });
    await page.locator('#vista-conversas .cartao-sessao[data-sessao="s-eq-front"]').waitFor({ timeout: 25000 });
    await page.locator('#vista-conversas [data-filtro="concluidas"]').click();
    await esperar(200);
    conferir((await page.locator('#vista-conversas [data-sessao="s-eq-front"]').count()) === 0,
      `${rot}: #6 filha esperando_ok vetada de Concluídas`);
    await page.locator('#vista-conversas [data-filtro="ativas"]').click();
    await page.locator('#vista-conversas [data-sessao="s-eq-front"][data-esperando-ok="1"]').waitFor({ timeout: 5000 });
    conferir(true, `${rot}: #6 filha esperando_ok aparece em Ativas com selo Esperando ok`);

    // 4. #2 "Lembrar…" via botão ⋯ (>= 40×40 px) + diálogo 5 presets sem texto
    await auditarTela(page, `${rot} [Conversas]`, movel, ['#vista-conversas [data-acao="conv-opcoes"]']);
    const btMaisMae = page.locator('#vista-conversas [data-opcoes-sessao="s-eq-mae"]').first();
    await btMaisMae.click();
    await page.locator('.menu-ctx [data-ctx-acao="lembrar-conversa"]').waitFor({ timeout: 5000 });
    await page.locator('.menu-ctx [data-ctx-acao="lembrar-conversa"]').click();
    await page.locator('dialog.n3a-lemb-dlg[open]').waitFor({ timeout: 5000 });
    const nPresets = await page.locator('dialog.n3a-lemb-dlg .n3a-lemb-preset').count();
    conferir(nPresets === 5, `${rot}: #2 diálogo Lembrar… mostra 5 presets (${nPresets})`);
    await auditarTela(page, `${rot} [Diálogo Lembrar…]`, movel, [
      'dialog.n3a-lemb-dlg .n3a-lemb-preset',
      'dialog.n3a-lemb-dlg [data-acao="lembrete-salvar"]',
    ]);
    if (tirarPrint) await page.screenshot({ path: join(SAIDA, `03-lembrar-${rot}.png`), fullPage: false });
    await page.locator('dialog.n3a-lemb-dlg [data-acao="lembrete-salvar"]').click();
    await page.locator('dialog.n3a-lemb-dlg[open]').waitFor({ state: 'detached', timeout: 5000 });
    await page.locator('#vista-conversas [data-sessao="s-eq-mae"] .n3a-selo-lemb:not([hidden])').waitFor({ timeout: 5000 });
    conferir(true, `${rot}: #2 lembrete salvo sem texto e selo de relógio exibido`);

    // 5. #5 Tamanho do texto do chat P | M | G | GG no #menu-pessoa
    const abrirMenuPessoa = async () => {
      if (movel) {
        const exp = await page.locator('#bt-mob-menu').getAttribute('aria-expanded');
        if (exp !== 'true') {
          await page.locator('#bt-mob-menu').click();
          await esperar(150);
        }
      }
      await page.locator('#bt-pessoa').click();
      await page.locator('#menu-pessoa:not([hidden]) .menu-texto-chat').waitFor({ timeout: 5000 });
    };
    const fecharMenuPessoa = async () => {
      await page.locator('#bt-pessoa').click();
      if (movel) {
        const exp = await page.locator('#bt-mob-menu').getAttribute('aria-expanded');
        if (exp === 'true') {
          await page.keyboard.press('Escape');
          await esperar(150);
        }
      }
    };
    await abrirMenuPessoa();
    await auditarTela(page, `${rot} [#menu-pessoa texto-chat]`, movel, ['#menu-pessoa .menu-texto-chat button']);
    await page.locator('#menu-pessoa button[data-texto-chat-op="g"]').click();
    conferir((await page.evaluate(() => document.documentElement.getAttribute('data-texto-chat'))) === 'g',
      `${rot}: #5 GG aplica data-texto-chat="g"`);
    await fecharMenuPessoa();

    // 6. Abre s-eq-mae: badge "1 esperando", #3 topo compacto desktop, #1 Narrador, #5 19px sem overflow
    await page.locator('#vista-conversas .cartao-sessao[data-sessao="s-eq-mae"]').click();
    await page.locator('#conversa:not([hidden]) .prosa').first().waitFor({ timeout: 10000 });
    await esperar(300);

    // #6 badge "1 esperando" em --vez na conversa mãe
    const badgeTxt = (await page.locator('#conversa button.ma-cab-badge').innerText()).trim();
    const badgeVez = await page.locator('#conversa button.ma-cab-badge').evaluate((el) => el.classList.contains('vez'));
    conferir(badgeTxt === '1 esperando' && badgeVez, `${rot}: #6 badge mãe exibe "1 esperando" em --vez (veio: "${badgeTxt}", vez=${badgeVez})`);

    // #5 fonte computada da .prosa em GG: 18px desktop / 19px mobile (<= 720px) + 0 overflow com código + tabela
    const fontProsa = await page.locator('#conversa .prosa').first().evaluate((el) => parseFloat(getComputedStyle(el).fontSize));
    const esperadoPx = movel ? 19 : 18;
    conferir(Math.abs(fontProsa - esperadoPx) <= 0.5, `${rot}: #5 .prosa em GG tem ${esperadoPx}px (medido: ${fontProsa}px)`);
    await auditarTela(page, `${rot} [Conversa GG 19px/18px]`, movel, ['#conversa [data-acao="narrar-turno"]']);

    // #1 Narrador Web Speech: alto-falante no turno + barra de controles + velocidade + pausa + parar
    await page.locator('#conversa [data-acao="narrar-turno"]').first().click();
    await page.locator('#conversa .n3a-narrador-bar:not([hidden])').waitFor({ timeout: 5000 });
    const falas1 = await page.evaluate(() => window.__falaReg.faladas);
    conferir(falas1.length >= 1 && !falas1.some((f) => /SEGREDO_CODIGO_NAO_LIDO/.test(f.text)),
      `${rot}: #1 narrador falou prosa sem .codigo-bloco (${falas1.length} fala(s))`);
    await auditarTela(page, `${rot} [Barra Narrador]`, movel, ['#conversa .n3a-narrador-bt']);
    if (tirarPrint) await page.screenshot({ path: join(SAIDA, `04-conversa-narrador-${rot}.png`), fullPage: false });
    await page.locator('#conversa [data-acao="narrar-velocidade"]').click();
    conferir((await page.locator('#conversa [data-acao="narrar-velocidade"]').innerText()).trim() === '1,25×',
      `${rot}: #1 velocidade ciclou para 1,25×`);
    await page.locator('#conversa [data-acao="narrar-pausar"]').click();
    conferir((await page.locator('#conversa [data-acao="narrar-pausar"]').getAttribute('aria-pressed')) === 'true',
      `${rot}: #1 pausar marca aria-pressed="true"`);
    await page.locator('#conversa [data-acao="narrar-parar"]').click();
    conferir(await page.locator('#conversa .n3a-narrador-bar').isHidden(), `${rot}: #1 parar oculta barra`);

    // Restaura texto do chat para M ('p')
    if (movel) {
      await page.locator('#conversa [data-acao="voltar"]').click();
      await esperar(150);
    }
    await abrirMenuPessoa();
    await page.locator('#menu-pessoa button[data-texto-chat-op="p"]').click();
    await fecharMenuPessoa();
    if (movel) {
      await page.locator('#vista-conversas .cartao-sessao[data-sessao="s-eq-mae"]').click();
      await page.locator('#conversa:not([hidden]) button.ma-cab-badge').waitFor({ timeout: 8000 });
    }

    // #7 Mini-selo "Acesso total" no delegado + selo herdado na folha filha
    await page.locator('#conversa button.ma-cab-badge').click();
    await page.locator('#conversa .n3a-eq-card .n3a-acesso-mini').waitFor({ timeout: 5000 });
    conferir(true, `${rot}: #7 mini-selo "Acesso total" visível no cartão do delegado`);
    await page.locator('#conversa .n3a-eq-card[data-abrir-sessao="s-eq-front"]').click();
    await page.locator('.n3a-folha-cab [data-acesso-total="1"]').waitFor({ timeout: 6000 });
    const folhaAcessoTxt = await page.locator('.n3a-folha-cab [data-acesso-total="1"]').innerText();
    conferir(/Acesso total · herdado de @coordena/.test(folhaAcessoTxt), `${rot}: #7 folha filha exibe "${folhaAcessoTxt}"`);
    await auditarTela(page, `${rot} [Folha Acesso total]`, movel, ['.n3a-folha-cab [data-acesso-total="1"]', '.n3a-folha-cab [data-acao="folha-fechar"]']);
    if (tirarPrint) await page.screenshot({ path: join(SAIDA, `05-folha-acesso-total-${rot}.png`), fullPage: false });
    await page.locator('.n3a-folha-cab [data-acao="folha-fechar"]').click();
    await page.locator('#folha-conversa-filha').waitFor({ state: 'detached', timeout: 4000 });

    // 7. #3 Topo compacto numa linha no desktop (>= 621px) + #7 selo acesso total em s-eq-front aberta direto
    await page.goto('/sessoes/s-eq-front');
    await page.locator('#conversa:not([hidden])').waitFor({ timeout: 25000 });
    if (!movel) {
      // Desktop: garante largura >= 621px (Modo Foco se painel lateral for estreito) para @container conversa (min-width: 621px)
      let entrouFoco = false;
      const largConv = await page.locator('#conversa').evaluate((el) => el.getBoundingClientRect().width);
      if (largConv < 621) {
        const btFoco = page.locator('#conversa [data-acao="foco"]');
        if (await btFoco.isVisible()) {
          await btFoco.click();
          entrouFoco = true;
          await esperar(200);
        }
      }
      await page.locator('#conversa .n3a-topo-bar:not([hidden]) [data-acesso-total="1"]').waitFor({ timeout: 10000 });
      const topoVis = await page.evaluate(() => {
        const bar = document.querySelector('.n3a-topo-bar:not([hidden])');
        if (!bar) return null;
        const r = bar.getBoundingClientRect();
        const maeSlot = document.querySelector('.painel-conversa .conv-mae-slot');
        const maeDisplay = maeSlot ? getComputedStyle(maeSlot).display : 'none';
        return {
          visivel: r.height > 0 && getComputedStyle(bar).display !== 'none',
          temOrigem: Boolean(bar.querySelector('[data-acao="topo-origem"]')),
          temPasta: Boolean(bar.querySelector('[data-acao="topo-pasta"]')),
          temArq: Boolean(bar.querySelector('[data-acao="topo-arquivos"]')),
          temAcesso: Boolean(bar.querySelector('[data-acesso-total="1"]')),
          temCompartilhar: /Compartilhar/i.test(bar.textContent || ''),
          maeOculto: maeDisplay === 'none',
        };
      });
      conferir(Boolean(topoVis && topoVis.visivel && topoVis.temOrigem && topoVis.temPasta && topoVis.temArq && topoVis.temAcesso && !topoVis.temCompartilhar && topoVis.maeOculto),
        `${rot}: #3/#7 topo compacto desktop 1 linha (${JSON.stringify(topoVis)})`);
      if (tirarPrint) await page.screenshot({ path: join(SAIDA, `06-topo-compacto-${rot}.png`), fullPage: false });
      if (entrouFoco) {
        await page.locator('#conversa [data-acao="foco"]').click();
        await esperar(150);
      }

      // #8b Regressão real de F5: abrir arquivo na Mesa, fechar a aba e recarregar → NÃO reabre o arquivo
      await page.goto('/vps/arquivo?caminho=docs/guia.md');
      await page.locator('.aba-nav[data-aba-id]').first().waitFor({ timeout: 25000 });
      await esperar(400);
      const urlAntes = new URL(page.url()).pathname + new URL(page.url()).search;
      conferir(urlAntes.startsWith('/vps/arquivo'), `${rot}: #8b arquivo aberto pela URL (${urlAntes})`);
      // Fecha a aba de arquivo pelo botão × da aba ativa
      const btFecharAba = page.locator('.aba-nav.ativa .aba-fechar').first();
      await btFecharAba.click();
      await esperar(300);
      const urlDepoisFechar = new URL(page.url()).pathname + new URL(page.url()).search;
      conferir(!urlDepoisFechar.startsWith('/vps/arquivo'), `${rot}: #8b fechar aba de arquivo limpou URL (${urlDepoisFechar})`);
      // F5 real
      await page.reload();
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
      await esperar(400);
      const urlAposF5 = new URL(page.url()).pathname + new URL(page.url()).search;
      const reabriu = await page.locator('[data-vista-arquivo="docs/guia.md"], .arq-vis-caminho').count();
      conferir(!urlAposF5.startsWith('/vps/arquivo') && reabriu === 0,
        `${rot}: #8b F5 após fechar arquivo NÃO reabriu (${urlAposF5}, arq=${reabriu})`);
    } else {
      // Mobile 360-430px: aguarda montagem do módulo lazy do topo e valida preservação debac3d2 + truncamento Acesso total.
      // Desde 23/12/2026 o topo do celular tem 2 linhas (lazy/n3a-celular.js): o selo grande mora na gaveta "Detalhes".
      // Com ela fechada, o botão da gaveta mostra o escudo; aberta, o selo aparece inteiro e truncado como antes.
      const btDetalhes = page.locator('#conversa [data-acao="detalhes-conversa"]');
      await page.locator('#conversa [data-acao="detalhes-conversa"].n3a-cel-alerta .n3a-acesso-ico').waitFor({ timeout: 10000 });
      const gavetaFechada = await page.evaluate(() => {
        const bt = document.querySelector('#conversa [data-acao="detalhes-conversa"]');
        const mob = document.querySelector('#conversa .n3a-topo-acesso-mob');
        const r = bt.getBoundingClientRect();
        return {
          rotulo: /Acesso total/.test(bt.getAttribute('aria-label') || ''),
          alvo: r.width >= 39.5 && r.height >= 39.5,
          cabe: r.right <= window.innerWidth + 1,
          seloNaGaveta: !mob || getComputedStyle(mob).display === 'none',
        };
      });
      conferir(gavetaFechada.rotulo && gavetaFechada.alvo && gavetaFechada.cabe && gavetaFechada.seloNaGaveta,
        `${rot}: #7 mobile com a gaveta fechada mostra o escudo de Acesso total no topo (${JSON.stringify(gavetaFechada)})`);
      await btDetalhes.tap();
      await page.locator('#conversa .n3a-topo-acesso-mob [data-acesso-total="1"]').waitFor({ timeout: 10000 });
      const mobCheck = await page.evaluate(() => {
        const bar = document.querySelector('#conversa .n3a-topo-bar');
        const mob = document.querySelector('#conversa .n3a-topo-acesso-mob');
        const selo = mob && mob.querySelector('[data-acesso-total="1"]');
        return {
          barOculta: !bar || getComputedStyle(bar).display === 'none',
          seloVis: Boolean(selo && selo.getBoundingClientRect().height >= 39.5),
          seloCabe: Boolean(selo && selo.getBoundingClientRect().right <= window.innerWidth + 1),
        };
      });
      conferir(mobCheck.barOculta && mobCheck.seloVis && mobCheck.seloCabe,
        `${rot}: #3/#7 mobile preserva cabeçalho compacto e trunca Acesso total (${JSON.stringify(mobCheck)})`);
      await auditarTela(page, `${rot} [Mobile s-eq-front Acesso total]`, movel, ['#conversa .n3a-topo-acesso-mob [data-acesso-total="1"]']);
      if (tirarPrint) await page.screenshot({ path: join(SAIDA, `06-mobile-acesso-${rot}.png`), fullPage: false });
      await btDetalhes.tap();
    }

    conferir(csp.length === 0, `${rot}: 0 violações de CSP (${JSON.stringify(csp)})`);
    conferir(erros.length === 0, `${rot}: 0 erros JS (${erros.join('; ')})`);
    conferir(httpRuim.length === 0, `${rot}: 0 respostas HTTP >= 400 (${httpRuim.join('; ')})`);
  } finally {
    await ctx.close();
  }
}

await navegador.close();
await sim.fechar();

process.stdout.write(`\nResumo Playwright 0.17.1 Frente D: ${total - falhas}/${total} OK, ${falhas} falhas. Prints em ${SAIDA}\n`);
process.exit(falhas ? 1 : 0);
