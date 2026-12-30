#!/usr/bin/env node
// Prova Playwright real: Tela /ideias, Drawer estilo Muse, Brainstorming e integrações.
// Valida desktop (1280×800) e mobile (360×740, 430×932) nos temas claro e escuro:
// - 0 px de overflow horizontal, alvos táteis >= 40 px, rodapé do Drawer >= 44 px, campos >= 16 px no mobile
// - 0 erros JS, 0 violações de CSP / Trusted Types, 0 atributo style= em /ideias e no Drawer
// - Menu lateral #aba-ideias, 3 abas (Para você, Empresa, Pessoal), busca, filtros rápidos
// - Drawer estilo Muse ("O que está incluído", "Como funciona", S-24, rodapé fixo ... + CTA / ✓ Instalado)
// - Trava humana A4/S-24: Usar agora com {{variaveis}} vai pro rascunho da Caixa com 0 POST /api/v1/sessoes;
//   Instalar rotina exige confirmação e vira ✓ Instalado
// - Brainstorming personalizado + SSE ao vivo (ideia.brainstorming) + revelação M-73 (U+202E)
// - CRUD (Nova ideia, Dispensar + Desfazer, Apagar) + atalhos contextuais (Caixa, Agenda, paleta /)
// - Ocultação completa e bloqueio 403 para conta so_apps (caio)
//
// Uso: node portal-testes/ideias-playwright.mjs [--saida /tmp/corppane-ideias-prints]

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/corppane-ideias-prints';
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback require */ }
  return createRequire(import.meta.url)('playwright');
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
let total = 0;
let falhas = 0;
function conferir(ok, msg) {
  total++;
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const sim = criarServidorN3a();
const base = await sim.escutar(0, '127.0.0.1');
const pw = await carregarPlaywright();
const nav = await pw.chromium.launch({ headless: true });

function vigiarErros(page) {
  const erros = [];
  const urlsErro = [];
  page.on('pageerror', (e) => erros.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() !== 'error') return;
    const t = m.text();
    if (/^Failed to load resource: the server responded with a status of (401|403|404)\b/.test(t)) return;
    erros.push(`console.error: ${t}`);
  });
  page.on('response', (r) => {
    if (r.status() >= 500) urlsErro.push(`${r.status()} ${r.url()}`);
  });
  return {
    erros,
    urlsErro,
    async csp() {
      return page.evaluate(() => window.__cspViols || []);
    },
  };
}

async function prepararPagina(ctx, viewport) {
  const page = await ctx.newPage();
  await page.setViewportSize(viewport);
  await page.addInitScript(() => {
    window.__cspViols = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__cspViols.push(`${e.violatedDirective}:${e.blockedURI || e.sample || ''}`);
    });
  });
  return page;
}

async function entrar(page, pessoa, senha) {
  await page.goto(base, { waitUntil: 'domcontentloaded' });
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 10000 });
  await form.locator('input[name="pessoa"]').fill(pessoa);
  await form.locator('input[name="senha"]').fill(senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 10000 });
}

async function definirTema(page, tema) {
  await page.evaluate((t) => {
    document.documentElement.dataset.tema = t;
    document.documentElement.dataset.paleta = 'oldschool';
    try { localStorage.setItem('nucleo.tema', t); } catch { /* */ }
  }, tema);
  await esperar(120);
}

async function auditarGeometria(page, rotulo, { ehMobile = false, checarDrawer = false } = {}) {
  const m = await page.evaluate(({ ehMobile: mob, checarDrawer: drw }) => {
    const overflowX = document.documentElement.scrollWidth - window.innerWidth;
    const vista = document.getElementById('vista-ideias');
    const dlg = document.querySelector('dialog.id-detalhe[open]');
    const raiz = drw && dlg ? dlg : vista;
    const comStyle = raiz ? raiz.querySelectorAll('[style]').length : 0;

    // Alvos táteis mínimos (mobile >= 40px, rodapé do Drawer >= 44px em desktop e mobile)
    const alvosPequenos = [];
    if (raiz) {
      const seletores = drw
        ? ['.dlg-rodape > button', '.dlg-rodape > details > summary', '.dlg-cab button[aria-label="Fechar"]']
        : ['.id-abas button', '.id-seg button', '.id-menu > summary', '.id-cab-acoes button:not([hidden])'];
      for (const sel of seletores) {
        for (const el of raiz.querySelectorAll(sel)) {
          const r = el.getBoundingClientRect();
          if (r.width === 0 || r.height === 0) continue;
          const min = drw && el.closest('.dlg-rodape') ? 44 : (mob ? 40 : 30);
          if (r.height < min - 0.5 || r.width < min - 0.5) {
            alvosPequenos.push(`${sel}(${Math.round(r.width)}x${Math.round(r.height)}<${min})`);
          }
        }
      }
    }

    // Font-size >= 16px nos campos mobile (evita auto-zoom iOS)
    const camposPequenos = [];
    if (mob && raiz) {
      for (const el of raiz.querySelectorAll('input, textarea, select')) {
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        const fs = parseFloat(getComputedStyle(el).fontSize || '0');
        if (fs < 15.9) camposPequenos.push(`${el.tagName}:${fs}px`);
      }
    }

    const dlgOverflow = drw && dlg ? (dlg.scrollWidth - dlg.clientWidth) : 0;
    const dlgForaTela = drw && dlg ? (dlg.getBoundingClientRect().right > window.innerWidth + 1 || dlg.getBoundingClientRect().left < -1) : false;

    return { overflowX, comStyle, alvosPequenos, camposPequenos, dlgOverflow, dlgForaTela };
  }, { ehMobile, checarDrawer });

  conferir(m.overflowX <= 0, `[${rotulo}] overflow-x === 0 (obtido: ${m.overflowX}px)`);
  conferir(m.comStyle === 0, `[${rotulo}] 0 atributos style= inline (obtido: ${m.comStyle})`);
  conferir(m.alvosPequenos.length === 0, `[${rotulo}] alvos táteis >= 40/44px (${m.alvosPequenos.join(', ') || 'ok'})`);
  if (ehMobile) {
    conferir(m.camposPequenos.length === 0, `[${rotulo}] campos >= 16px no mobile (${m.camposPequenos.join(', ') || 'ok'})`);
  }
  if (checarDrawer) {
    conferir(m.dlgOverflow <= 1 && !m.dlgForaTela, `[${rotulo}] Drawer cabe na viewport (overflow=${m.dlgOverflow}, fora=${m.dlgForaTela})`);
  }
}

try {
  // =========================================================================
  // 1. Desktop 1280×800 (claro + escuro) + fluxos completos
  // =========================================================================
  const ctxDesk = await nav.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await prepararPagina(ctxDesk, { width: 1280, height: 800 });
  const vigia = vigiarErros(page);

  await entrar(page, sim.credenciais.pessoa, sim.credenciais.senha);
  await definirTema(page, 'claro');

  // Menu lateral tem #aba-ideias e abre /ideias
  const temAba = await page.locator('#aba-ideias').isVisible();
  conferir(temAba, 'Desktop: botão #aba-ideias visível no menu lateral');
  await page.click('#aba-ideias');
  await page.waitForSelector('#vista-ideias li.id-linha', { timeout: 10000 });
  conferir(page.url().includes('/ideias'), `Desktop: URL atualizada para /ideias (${page.url()})`);

  const qtdEmpresa = await page.locator('#vista-ideias li.id-linha').count();
  conferir(qtdEmpresa >= 15, `Desktop: aba Empresa renderiza catálogo de fábrica (${qtdEmpresa} ideias)`);
  await auditarGeometria(page, 'desktop-1280-claro-lista');
  await page.screenshot({ path: join(SAIDA, 'desktop-1280-claro-lista.png') });

  // Filtros rápidos e busca
  await page.click('#vista-ideias button[data-filtro-tipo="pedidos"]');
  const qtdPedidos = await page.locator('#vista-ideias li.id-linha').count();
  conferir(qtdPedidos > 0 && qtdPedidos < qtdEmpresa, `Desktop: filtro Pedidos funciona (${qtdPedidos} de ${qtdEmpresa})`);
  await page.click('#vista-ideias button[data-filtro-tipo="todos"]');
  await page.fill('#vista-ideias input.id-busca', 'dossiê');
  await esperar(220);
  const qtdBusca = await page.locator('#vista-ideias li.id-linha').count();
  conferir(qtdBusca >= 1 && qtdBusca <= 3, `Desktop: busca instantânea filtra por texto (${qtdBusca})`);
  await page.fill('#vista-ideias input.id-busca', '');
  await esperar(220);

  // Aba Pessoal
  await page.click('#vista-ideias button[data-subvista="pessoal"]');
  const qtdPessoal = await page.locator('#vista-ideias li.id-linha').count();
  conferir(qtdPessoal >= 4, `Desktop: aba Pessoal lista ideias pessoais (${qtdPessoal})`);
  await page.click('#vista-ideias button[data-subvista="empresa"]');

  // Drawer estilo Muse em uma rotina + confirmação S-24 -> Instalado
  await page.click('#vista-ideias button[data-abrir-detalhe="fab_plano-do-dia-caixa-e-agenda"]');
  await page.waitForSelector('dialog.id-detalhe[open]', { timeout: 5000 });
  const textoDrawer = await page.locator('dialog.id-detalhe').innerText();
  conferir(textoDrawer.includes('O que está incluído') && textoDrawer.includes('Como funciona'), 'Drawer Muse: seções "O que está incluído" e "Como funciona" presentes');
  conferir(textoDrawer.includes('S-24'), 'Drawer Muse: nota de fronteira S-24 presente em rotina');
  const blocosInc = await page.locator('dialog.id-detalhe li.id-inc-item').count();
  conferir(blocosInc === 3, `Drawer Muse: 3 blocos incluídos com ícones locais (${blocosInc})`);
  await auditarGeometria(page, 'desktop-1280-claro-drawer', { checarDrawer: true });
  await page.screenshot({ path: join(SAIDA, 'desktop-1280-claro-drawer.png') });

  // Tema escuro (lista e Drawer)
  await definirTema(page, 'escuro');
  await auditarGeometria(page, 'desktop-1280-escuro-drawer', { checarDrawer: true });
  await page.screenshot({ path: join(SAIDA, 'desktop-1280-escuro-drawer.png') });

  // Instalar rotina: abre diálogo S-24 -> 0 rotinas criadas antes do ok humano -> confirma -> Instalado
  const regAntesInst = await (await fetch(`${base}/_sim/registro`)).json();
  const postRotAntes = regAntesInst.registro.filter((r) => r.metodo === 'POST' && r.caminho === '/api/orq/rotinas-so').length;
  await page.click('dialog.id-detalhe button[data-acao="detalhe-instalar"]');
  await page.waitForSelector('dialog[open] [data-fronteira="S-24"]', { timeout: 5000 });
  const regMeioInst = await (await fetch(`${base}/_sim/registro`)).json();
  const postRotMeio = regMeioInst.registro.filter((r) => r.metodo === 'POST' && r.caminho === '/api/orq/rotinas-so').length;
  conferir(postRotMeio === postRotAntes, 'S-24: clicar Instalar no Drawer não cria rotina antes da confirmação humana');

  await page.click('dialog[open] button[data-acao="confirmar-instalar-agenda"]');
  await page.waitForSelector('#vista-ideias li[data-ideia-id="fab_plano-do-dia-caixa-e-agenda"][data-instalada="1"]', { timeout: 8000 });
  conferir(true, 'S-24: após confirmação humana, rotina criada na Agenda e linha muda para Instalado');

  await page.screenshot({ path: join(SAIDA, 'desktop-1280-escuro-lista.png') });

  // Reabre Drawer -> CTA virou ✓ Instalado
  await page.click('#vista-ideias button[data-abrir-detalhe="fab_plano-do-dia-caixa-e-agenda"]');
  await page.waitForSelector('dialog.id-detalhe[open] button[data-acao="detalhe-instalada"]', { timeout: 5000 });
  const ctaInstTxt = await page.locator('dialog.id-detalhe button[data-acao="detalhe-instalada"]').innerText();
  conferir(ctaInstTxt.includes('Instalado'), `Drawer Muse: CTA principal virou ✓ Instalado ("${ctaInstTxt.trim()}")`);
  await page.click('dialog.id-detalhe .dlg-cab button[aria-label="Fechar"]');

  // Achado #3 (E2E 1): "Instalar -> Configurar outro horário" (PATCH in-place, zero 409)
  const linhaPlano = page.locator('#vista-ideias li[data-ideia-id="fab_plano-do-dia-caixa-e-agenda"]');
  await linhaPlano.locator('details.id-menu > summary').click();
  await linhaPlano.locator('button[data-acao="configurar-agenda"]').click();
  await page.waitForSelector('dialog[open] input[aria-label="Expressão cron (5 campos)"]', { timeout: 5000 });
  await page.fill('dialog[open] input[aria-label="Expressão cron (5 campos)"]', '15 8 * * 1-5');
  await page.click('dialog[open] button[data-acao="confirmar-instalar-agenda"]');
  await page.waitForSelector('dialog[open]', { state: 'detached', timeout: 8000 });
  const regPosReconf = await (await fetch(`${base}/_sim/registro`)).json();
  const patchesRotReconf = regPosReconf.registro.filter((r) => r.metodo === 'PATCH' && /^\/api\/orq\/rotinas-so\/\d+$/.test(r.caminho)).length;
  conferir(patchesRotReconf >= 1, `Achado #3: Configurar outro horário atualiza rotina existente via PATCH sem 409 (${patchesRotReconf})`);

  // Achado #3 (E2E 2): "Instalar -> Desinstalar -> Instalar novamente" contra simulador estrito de slug único (zero 409)
  await linhaPlano.locator('details.id-menu > summary').click();
  await linhaPlano.locator('button[data-acao="desinstalar"]').click();
  await page.waitForSelector('dialog[open] button.perigo', { timeout: 5000 });
  await page.click('dialog[open] button.perigo');
  await page.waitForSelector('#vista-ideias li[data-ideia-id="fab_plano-do-dia-caixa-e-agenda"][data-instalada="0"]', { timeout: 8000 });
  await page.click('#vista-ideias button[data-abrir-detalhe="fab_plano-do-dia-caixa-e-agenda"]');
  await page.waitForSelector('dialog.id-detalhe[open] button[data-acao="detalhe-instalar"]', { timeout: 5000 });
  await page.click('dialog.id-detalhe button[data-acao="detalhe-instalar"]');
  await page.waitForSelector('dialog[open] button[data-acao="confirmar-instalar-agenda"]', { timeout: 5000 });
  await page.click('dialog[open] button[data-acao="confirmar-instalar-agenda"]');
  await page.waitForSelector('#vista-ideias li[data-ideia-id="fab_plano-do-dia-caixa-e-agenda"][data-instalada="1"]', { timeout: 8000 });
  conferir(true, 'Achado #3: Instalar -> Desinstalar -> Instalar novamente passa sem 409');

  // Fluxo A4: Usar pedido com {{variaveis}} -> insere no rascunho da Caixa e 0 POST /api/v1/sessoes
  await definirTema(page, 'claro');
  const regAntesUsar = await (await fetch(`${base}/_sim/registro`)).json();
  const sessoesAntes = regAntesUsar.registro.filter((r) => r.metodo === 'POST' && r.caminho === '/api/v1/sessoes').length;
  await page.click('#vista-ideias button[data-abrir-detalhe="fab_dossie-rapido-de-prospect"]');
  await page.waitForSelector('dialog.id-detalhe[open] button[data-acao="detalhe-usar"]', { timeout: 5000 });
  await page.click('dialog.id-detalhe button[data-acao="detalhe-usar"]');
  await page.waitForSelector('dialog[open] input[name="empresa_ou_lead"]', { timeout: 5000 });
  await page.fill('dialog[open] input[name="empresa_ou_lead"]', 'Nerd Tech LTDA');
  await page.click('dialog[open] button[data-acao="inserir-rascunho"]');
  await page.waitForSelector('#vista-caixa:not([hidden])', { timeout: 5000 });
  const rascunhoCaixa = await page.locator('#vista-caixa textarea').first().inputValue();
  const regDepoisUsar = await (await fetch(`${base}/_sim/registro`)).json();
  const sessoesDepois = regDepoisUsar.registro.filter((r) => r.metodo === 'POST' && r.caminho === '/api/v1/sessoes').length;
  conferir(rascunhoCaixa.includes('Nerd Tech LTDA'), 'A4: Usar agora com variável preenche rascunho na Caixa');
  conferir(sessoesDepois === sessoesAntes, `A4: 0 POST /api/v1/sessoes ao usar ideia (${sessoesAntes} -> ${sessoesDepois})`);

  // Regressão: com chat aberto ao lado no desktop, ideia selecionada (com e sem variável) vai para a Caixa e preserva o chat
  const cartaoSessao = page.locator('#vista-caixa [data-sessao]').first();
  if (await cartaoSessao.count()) {
    await cartaoSessao.click();
    await page.waitForSelector('#conversa:not([hidden]) .comp-texto', { timeout: 5000 });
    const taChatAoLado = page.locator('#conversa .comp-texto').first();
    await taChatAoLado.fill('rascunho-chat-ao-lado');

    // 1) Ideia sem variável (via menu "..." -> Usar agora na Caixa)
    await page.click('#aba-ideias');
    await page.waitForSelector('#vista-ideias li[data-ideia-id="fab_plano-do-dia-caixa-e-agenda"]', { timeout: 5000 });
    const linSemVar = page.locator('#vista-ideias li[data-ideia-id="fab_plano-do-dia-caixa-e-agenda"]');
    await linSemVar.locator('details.id-menu > summary').click();
    await linSemVar.locator('button[data-acao="usar-agora"]').click();
    await page.waitForSelector('#vista-caixa:not([hidden])', { timeout: 5000 });
    const valCaixaSemVar = await page.locator('#vista-caixa textarea.compor-texto').first().inputValue();
    const valChatSemVar = await taChatAoLado.inputValue();
    const focoSemVar = await page.evaluate(() => document.activeElement && document.activeElement.id);
    conferir(valCaixaSemVar.includes('e-mails'), 'Chat ao lado: ideia sem variável preenche rascunho da Caixa');
    conferir(valChatSemVar === 'rascunho-chat-ao-lado', `Chat ao lado: compositor do chat permanece intacto (${valChatSemVar})`);
    conferir(focoSemVar === 'compor-texto', `Chat ao lado: foco vai para o compositor da Caixa (${focoSemVar})`);

    // 2) Ideia com variável (via Drawer -> Usar agora -> Inserir no rascunho)
    await page.click('#aba-ideias');
    await page.waitForSelector('#vista-ideias button[data-abrir-detalhe="fab_dossie-rapido-de-prospect"]', { timeout: 5000 });
    await page.click('#vista-ideias button[data-abrir-detalhe="fab_dossie-rapido-de-prospect"]');
    await page.waitForSelector('dialog.id-detalhe[open] button[data-acao="detalhe-usar"]', { timeout: 5000 });
    await page.click('dialog.id-detalhe button[data-acao="detalhe-usar"]');
    await page.waitForSelector('dialog[open] input[name="empresa_ou_lead"]', { timeout: 5000 });
    const temSeletorChat = await page.locator('dialog[open] select[aria-label="Onde inserir o rascunho"]').count();
    conferir(temSeletorChat === 0, 'Chat ao lado: modal de variáveis não oferece desvio para o chat aberto');
    await page.fill('dialog[open] input[name="empresa_ou_lead"]', 'Empresa Caixa');
    await page.click('dialog[open] button[data-acao="inserir-rascunho"]');
    await page.waitForSelector('#vista-caixa:not([hidden])', { timeout: 5000 });
    const valCaixaComVar = await page.locator('#vista-caixa textarea.compor-texto').first().inputValue();
    const valChatComVar = await taChatAoLado.inputValue();
    conferir(valCaixaComVar.includes('Empresa Caixa'), 'Chat ao lado: ideia com variável preenche rascunho da Caixa');
    conferir(valChatComVar === 'rascunho-chat-ao-lado', 'Chat ao lado: compositor do chat segue intacto após ideia com variável');

    // Fecha o chat aberto ao lado para continuar o restante da suíte no estado limpo
    const btFecharConv = page.locator('#conversa button[data-acao="fechar"], #conversa button[aria-label="Fechar conversa"]').first();
    if (await btFecharConv.count()) await btFecharConv.click();
  }

  // Atalho contextual na Caixa (botão Ideias + paleta / com ?incluir_ideias=1)
  const btIdeiasCaixa = await page.locator('#vista-caixa button[data-acao="abrir-ideias"]').isVisible();
  conferir(btIdeiasCaixa, 'Caixa: botão sutil "Ideias" disponível no compositor');
  const taCaixa = page.locator('#vista-caixa textarea').first();
  await taCaixa.fill('/dossie');
  await taCaixa.dispatchEvent('input');
  await page.waitForSelector('#caixa-paleta:not([hidden])', { timeout: 5000 });
  const txtPaleta = await page.locator('#caixa-paleta').innerText();
  conferir(txtPaleta.includes('dossiê') || txtPaleta.includes('Dossiê'), 'Caixa paleta /: inclui ideias de pedido via /api/v1/prompts?incluir_ideias=1');
  await taCaixa.fill('');

  // Atalho contextual na Agenda
  await page.click('#aba-agenda');
  await page.waitForSelector('#vista-agenda button[data-acao="agenda-ver-ideias"]', { timeout: 8000 });
  conferir(await page.locator('#vista-agenda button[data-acao="agenda-ver-ideias"]').isVisible(), 'Agenda: botão sutil "Ver ideias" presente no cabeçalho');
  await page.click('#vista-agenda button[data-acao="agenda-ver-ideias"]');
  await page.waitForSelector('#vista-ideias:not([hidden])', { timeout: 5000 });

  // Brainstorming personalizado + SSE ao vivo + revelação M-73
  await page.click('#vista-ideias button[data-subvista="para-voce"]');
  await page.waitForSelector('#vista-ideias button[data-acao="brainstorming-principal"]', { timeout: 5000 });
  await page.click('#vista-ideias button[data-acao="brainstorming-principal"]');
  await page.waitForSelector('dialog[open] button[data-acao="brainstorming-iniciar"]', { timeout: 5000 });
  const maxFoco = await page.locator('dialog[open] textarea').getAttribute('maxlength');
  conferir(maxFoco === '400', `B3: foco do brainstorming tem maxlength="400" (obtido: ${maxFoco})`);
  await page.fill('dialog[open] textarea', 'Economizar no consumo de agentes');
  await page.click('dialog[open] button[data-acao="brainstorming-iniciar"]');
  await esperar(400);

  // Volta pra /ideias e injeta resposta do agente via MCP (emite SSE ideia.brainstorming)
  await page.click('#aba-ideias');
  await page.waitForSelector('#vista-ideias button[data-subvista="para-voce"]', { timeout: 5000 });
  await page.click('#vista-ideias button[data-subvista="para-voce"]');
  await fetch(`${base}/_sim/ideia-propor`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      pessoa: 'ana',
      area: 'trabalho',
      esfera: 'empresa',
      itens: [{
        esfera: 'empresa',
        categoria: 'financeiro-custos',
        tipo: 'rotina',
        icone: 'cifrao',
        titulo: 'Posso alertar picos de gasto de IA\u202E toda manhã.',
        descricao: 'Compara o gasto diário com sua média móvel e aponta o agente que mais consumiu.',
        como_funciona: 'Entrega um resumo toda manhã com recomendações sem pausar nada sozinho.',
        corpo_prompt: 'Analise o consumo das últimas 24h e liste os 3 maiores custos.',
        motivo_personalizacao: 'Baseado no foco informado e nas rotinas\u202E ativas desta área.',
      }],
    }),
  });
  await page.waitForSelector('#vista-ideias li.id-linha .id-motivo', { timeout: 8000 });
  const txtParaVoce = await page.locator('#vista-ideias').innerText();
  conferir(txtParaVoce.includes('Sugerida porque:') && txtParaVoce.includes('U+202E'), 'Brainstorming SSE ao vivo: Para você atualiza com "Sugerida porque:" e revela M-73 (U+202E)');

  // CRUD + R1 (A3, A4, M7, B2): criar ideia PESSOAL sem area com {{NomeProjeto}}, editar com esfera travada, dispensar + F5 + restaurar + apagar
  await page.click('#vista-ideias button[data-acao="nova-ideia"]');
  await page.waitForSelector('dialog[open] button[data-acao="salvar-ideia"]', { timeout: 5000 });
  await page.selectOption('dialog[open] select[aria-label="Esfera"]', 'pessoal');
  await page.fill('dialog[open] input[aria-label="Título em primeira pessoa"]', 'Posso revisar PRs e entregas pessoais.');
  await page.fill('dialog[open] textarea[aria-label="Descrição curta"]', 'Resumo de risco antes de subir.');
  await page.fill('dialog[open] textarea[aria-label="Corpo do prompt"]', 'Revise a fila de entregas de {{NomeProjeto}}.');
  await page.click('dialog[open] button[data-acao="salvar-ideia"]');
  await page.waitForSelector('#vista-ideias li.id-linha:has-text("Posso revisar PRs")', { timeout: 5000 });
  const linhaCustom = page.locator('#vista-ideias li.id-linha:has-text("Posso revisar PRs")');
  conferir((await linhaCustom.innerText()).includes('Personalizada'), 'A3/B2: Nova ideia pessoal criada sem area (201) e com selo Personalizada');

  // M7: editar trava select Esfera e salva sem enviar esfera/area
  await linhaCustom.locator('details.id-menu > summary').click();
  await linhaCustom.locator('button[data-acao="ver-prompt"]').click();
  await page.waitForSelector('dialog[open] button[data-acao="salvar-ideia"]', { timeout: 5000 });
  const esfTravada = await page.locator('dialog[open] select[aria-label="Esfera"]').isDisabled();
  const promptNorm = await page.locator('dialog[open] textarea[aria-label="Corpo do prompt"]').inputValue();
  conferir(esfTravada, 'M7: edição de ideia trava Seção (esfera)');
  conferir(promptNorm.includes('{{nomeprojeto}}'), `B2: placeholder normalizado para minúsculas (${promptNorm})`);
  await page.fill('dialog[open] input[aria-label="Título em primeira pessoa"]', 'Posso revisar PRs e entregas antes das 17h.');
  await page.click('dialog[open] button[data-acao="salvar-ideia"]');
  await page.waitForSelector('#vista-ideias li.id-linha:has-text("antes das 17h")', { timeout: 5000 });
  const linhaEditada = page.locator('#vista-ideias li.id-linha:has-text("antes das 17h")');

  // A4: Dispensar, dar F5 real e confirmar que "Ver dispensadas" continua disponível e restaura
  await linhaEditada.locator('details.id-menu > summary').click();
  await linhaEditada.locator('button[data-acao="dispensar"]').click();
  await page.waitForSelector('.aviso-bt:has-text("Desfazer")', { timeout: 5000 });
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#vista-ideias button[data-subvista="pessoal"]', { timeout: 10000 });
  await page.click('#vista-ideias button[data-subvista="pessoal"]');
  await page.waitForSelector('#vista-ideias button[data-acao="alternar-dispensadas"]', { timeout: 10000 });
  conferir(true, 'A4: botão "Ver dispensadas" sobrevive ao F5 (incluir_dispensadas=1)');
  await page.click('#vista-ideias button[data-acao="alternar-dispensadas"]');
  await page.waitForSelector('#vista-ideias li.id-linha:has-text("antes das 17h")', { timeout: 5000 });
  const linhaDisp = page.locator('#vista-ideias li.id-linha:has-text("antes das 17h")');
  await linhaDisp.locator('details.id-menu > summary').click();
  await linhaDisp.locator('button[data-acao="restaurar"]').click();
  await esperar(300);

  // Apagar ideia própria
  const linhaRest = page.locator('#vista-ideias li.id-linha:has-text("antes das 17h")');
  await linhaRest.locator('details.id-menu > summary').click();
  await linhaRest.locator('button[data-acao="apagar"]').click();
  await page.waitForSelector('dialog[open] button.perigo', { timeout: 5000 });
  await page.click('dialog[open] button.perigo');
  await esperar(250);
  conferir(await page.locator('#vista-ideias li.id-linha:has-text("antes das 17h")').count() === 0, 'CRUD: Apagar ideia própria remove da lista');

  conferir(vigia.erros.length === 0 && vigia.urlsErro.length === 0, `Desktop: 0 erros JS/5xx (${[...vigia.erros, ...vigia.urlsErro].join('; ') || 'ok'})`);
  const cspDesk = await vigia.csp();
  conferir(cspDesk.length === 0, `Desktop: 0 violações de CSP/Trusted Types (${cspDesk.join('; ') || 'ok'})`);
  await ctxDesk.close();

  // =========================================================================
  // 2. Mobile 360×740 e 430×932 (claro + escuro) — lista + folha inferior Muse
  // =========================================================================
  for (const [w, h, tema] of [
    [360, 740, 'claro'],
    [360, 740, 'escuro'],
    [430, 932, 'claro'],
    [430, 932, 'escuro'],
  ]) {
    const rot = `mobile-${w}x${h}-${tema}`;
    const ctxMob = await nav.newContext({ viewport: { width: w, height: h }, isMobile: true, hasTouch: true });
    const pMob = await prepararPagina(ctxMob, { width: w, height: h });
    const vMob = vigiarErros(pMob);
    await entrar(pMob, sim.credenciais.pessoa, sim.credenciais.senha);
    await pMob.goto(`${base}/ideias/empresa`, { waitUntil: 'domcontentloaded' });
    await pMob.waitForSelector('#vista-ideias li.id-linha', { timeout: 10000 });
    await definirTema(pMob, tema);
    await esperar(150);

    await auditarGeometria(pMob, `${rot}-lista`, { ehMobile: true });
    if (w === 360 && tema === 'claro') await pMob.screenshot({ path: join(SAIDA, 'mobile-360-claro-lista.png') });
    if (w === 430 && tema === 'claro') await pMob.screenshot({ path: join(SAIDA, 'mobile-430-claro-lista.png') });

    // Abre folha inferior (Drawer mobile)
    await pMob.click('#vista-ideias button[data-abrir-detalhe="fab_plano-do-dia-caixa-e-agenda"]');
    await pMob.waitForSelector('dialog.id-detalhe[open]', { timeout: 5000 });
    await esperar(120);
    await auditarGeometria(pMob, `${rot}-drawer`, { ehMobile: true, checarDrawer: true });
    if (w === 360 && tema === 'claro') await pMob.screenshot({ path: join(SAIDA, 'mobile-360-claro-drawer.png') });
    if (w === 360 && tema === 'escuro') await pMob.screenshot({ path: join(SAIDA, 'mobile-360-escuro-drawer.png') });
    await pMob.click('dialog.id-detalhe .dlg-cab button[aria-label="Fechar"]');

    // Checa Para você em 430 escuro
    if (w === 430 && tema === 'escuro') {
      await pMob.click('#vista-ideias button[data-subvista="para-voce"]');
      await esperar(150);
      await auditarGeometria(pMob, `${rot}-paravoce`, { ehMobile: true });
      await pMob.screenshot({ path: join(SAIDA, 'mobile-430-escuro-paravoce.png') });
    }

    conferir(vMob.erros.length === 0 && vMob.urlsErro.length === 0, `[${rot}] 0 erros JS/5xx (${[...vMob.erros, ...vMob.urlsErro].join('; ') || 'ok'})`);
    conferir((await vMob.csp()).length === 0, `[${rot}] 0 violações de CSP`);
    await ctxMob.close();
  }

  // =========================================================================
  // 3. Conta so_apps (caio): ocultação completa e 403
  // =========================================================================
  const ctxSoApps = await nav.newContext({ viewport: { width: 1280, height: 800 } });
  const pSo = await prepararPagina(ctxSoApps, { width: 1280, height: 800 });
  const vSo = vigiarErros(pSo);
  await entrar(pSo, sim.credenciaisCaio.pessoa, sim.credenciaisCaio.senha);
  await esperar(200);
  const abaVisivelSoApps = await pSo.locator('#aba-ideias').isVisible();
  conferir(!abaVisivelSoApps, 'so_apps: #aba-ideias completamente oculto no menu lateral');
  await pSo.goto(`${base}/ideias`, { waitUntil: 'domcontentloaded' });
  await pSo.locator('#casca:not([hidden])').waitFor({ timeout: 10000 });
  await esperar(250);
  const vistaIdeiasVisivel = await pSo.locator('#vista-ideias').isVisible();
  conferir(!vistaIdeiasVisivel, 'so_apps: navegar direto para /ideias não exibe #vista-ideias (redireciona para Apps)');
  const stApiSoApps = await pSo.evaluate(async () => (await fetch('/api/v1/ideias')).status);
  conferir(stApiSoApps === 403, `so_apps: GET /api/v1/ideias devolve 403 (${stApiSoApps})`);
  conferir(vSo.erros.length === 0 && vSo.urlsErro.length === 0, `so_apps: 0 erros JS/5xx (${[...vSo.erros, ...vSo.urlsErro].join('; ') || 'ok'})`);
  await ctxSoApps.close();

  // =========================================================================
  // 4. Achado #4 (C-B3): área ativa somente_leitura (com e sem outra área editável)
  // =========================================================================
  const setAreaRo = (area, somente_leitura) => fetch(`${base}/_sim/area-estado`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ area, somente_leitura }),
  });
  const ctxCb3 = await nav.newContext({ viewport: { width: 1280, height: 800 } });
  const pCb3 = await prepararPagina(ctxCb3, { width: 1280, height: 800 });
  const vCb3 = vigiarErros(pCb3);
  try {
    // 4a. trabalho = somente_leitura, clientes = editável -> rotina pessoal e brainstorming pessoal usam fallback 'clientes' sem 403
    await setAreaRo('trabalho', true);
    await setAreaRo('clientes', false);
    await entrar(pCb3, sim.credenciais.pessoa, sim.credenciais.senha);
    await pCb3.goto(`${base}/ideias/pessoal`, { waitUntil: 'domcontentloaded' });
    await pCb3.waitForSelector('#vista-ideias button[data-abrir-detalhe="fab_encontrar-cancelar-assinaturas-pessoais"]', { timeout: 10000 });
    await pCb3.click('#vista-ideias button[data-abrir-detalhe="fab_encontrar-cancelar-assinaturas-pessoais"]');
    await pCb3.waitForSelector('dialog.id-detalhe[open] button[data-acao="detalhe-instalar"]', { timeout: 5000 });
    await pCb3.click('dialog.id-detalhe button[data-acao="detalhe-instalar"]');
    await pCb3.waitForSelector('dialog[open] button[data-acao="confirmar-instalar-agenda"]', { timeout: 5000 });
    await pCb3.click('dialog[open] button[data-acao="confirmar-instalar-agenda"]');
    await pCb3.waitForSelector('#vista-ideias li[data-ideia-id="fab_encontrar-cancelar-assinaturas-pessoais"][data-instalada="1"]', { timeout: 8000 });
    conferir(true, 'Achado #4 (C-B3): rotina pessoal instala via área editável fallback quando ativa é somente_leitura');

    // Brainstorming pessoal via fallback 'clientes' (201, zero 403)
    await pCb3.click('#vista-ideias button[data-acao="brainstorming-cab"]');
    await pCb3.waitForSelector('dialog[open] button[data-acao="brainstorming-iniciar"]', { timeout: 5000 });
    const empDesab = await pCb3.locator('dialog[open] button[data-escopo="empresa"]').isDisabled();
    conferir(empDesab, 'Achado #4 (C-B3): escopo empresa desabilitado em área ativa somente_leitura');
    await pCb3.click('dialog[open] button[data-acao="brainstorming-iniciar"]');
    await esperar(350);
    conferir(vCb3.erros.length === 0, `Achado #4 (C-B3): brainstorming pessoal via área editável fallback sem erros (${vCb3.erros.join('; ') || 'ok'})`);

    // Conclui a rodada de brainstorming para sair do estado "em_andamento" antes do cenário 4b
    await fetch(`${base}/_sim/ideia-propor`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pessoa: 'ana', area: 'clientes', esfera: 'pessoal', itens: [] }),
    });

    // Desinstala a rotina pessoal para testar o bloqueio honesto no cenário 4b
    await pCb3.goto(`${base}/ideias/pessoal`, { waitUntil: 'domcontentloaded' });
    await pCb3.waitForSelector('#vista-ideias li[data-ideia-id="fab_encontrar-cancelar-assinaturas-pessoais"][data-instalada="1"]', { timeout: 10000 });
    const linAssin = pCb3.locator('#vista-ideias li[data-ideia-id="fab_encontrar-cancelar-assinaturas-pessoais"]');
    await linAssin.locator('details.id-menu > summary').click();
    await linAssin.locator('button[data-acao="desinstalar"]').click();
    await pCb3.waitForSelector('dialog[open] button.perigo', { timeout: 5000 });
    await pCb3.click('dialog[open] button.perigo');
    await pCb3.waitForSelector('#vista-ideias li[data-ideia-id="fab_encontrar-cancelar-assinaturas-pessoais"][data-instalada="0"]', { timeout: 8000 });

    // 4b. TODAS as áreas somente_leitura (areaEditavelParaAcao() === ''):
    // brainstorming e instalar rotina pessoal ficam desabilitados com nota C-B3,
    // mas criar e salvar na paleta / pedido pessoal continuam 100% liberados!
    await setAreaRo('clientes', true);
    await pCb3.goto(`${base}/ideias/pessoal`, { waitUntil: 'domcontentloaded' });
    await pCb3.waitForSelector('#vista-ideias li.id-linha', { timeout: 10000 });
    const brainCabDesab = await pCb3.locator('#vista-ideias button[data-acao="brainstorming-cab"]').isDisabled();
    conferir(brainCabDesab, 'Achado #4 (C-B3): botão brainstorming desabilitado sem nenhuma área editável');

    await pCb3.click('#vista-ideias button[data-abrir-detalhe="fab_encontrar-cancelar-assinaturas-pessoais"]');
    await pCb3.waitForSelector('dialog.id-detalhe[open]', { timeout: 5000 });
    const instRotDesab = await pCb3.locator('dialog.id-detalhe button[data-acao="detalhe-instalar"]').isDisabled();
    const notaCb3Drawer = await pCb3.locator('dialog.id-detalhe [data-fronteira="C-B3"]').isVisible();
    conferir(instRotDesab && notaCb3Drawer, 'Achado #4 (C-B3): Drawer desabilita Instalar rotina pessoal e exibe nota C-B3');
    await pCb3.click('dialog.id-detalhe .dlg-cab button[aria-label="Fechar"]');

    // Pedido pessoal (Nova ideia + Salvar na paleta / + Apagar) segue 100% liberado
    await pCb3.click('#vista-ideias button[data-acao="nova-ideia"]');
    await pCb3.waitForSelector('dialog[open] button[data-acao="salvar-ideia"]', { timeout: 5000 });
    await pCb3.fill('dialog[open] input[aria-label="Título em primeira pessoa"]', 'Posso organizar minhas leituras C-B3.');
    await pCb3.fill('dialog[open] textarea[aria-label="Corpo do prompt"]', 'Organize minha fila de leitura.');
    await pCb3.click('dialog[open] button[data-acao="salvar-ideia"]');
    await pCb3.waitForSelector('#vista-ideias li.id-linha:has-text("leituras C-B3")', { timeout: 8000 });
    const linPesCb3 = pCb3.locator('#vista-ideias li.id-linha:has-text("leituras C-B3")');
    await linPesCb3.locator('details.id-menu > summary').click();
    await linPesCb3.locator('button[data-acao="instalar-paleta"]').click();
    await pCb3.waitForSelector('#vista-ideias li.id-linha[data-instalada="1"]:has-text("leituras C-B3")', { timeout: 8000 });
    conferir(true, 'Achado #4 (C-B3): criar e salvar na paleta / pedido pessoal seguem 100% liberados sem área editável');

    conferir(vCb3.erros.length === 0 && vCb3.urlsErro.length === 0, `Achado #4 (C-B3): 0 erros JS/5xx (${[...vCb3.erros, ...vCb3.urlsErro].join('; ') || 'ok'})`);
    conferir((await vCb3.csp()).length === 0, 'Achado #4 (C-B3): 0 violações de CSP');
  } finally {
    await setAreaRo('trabalho', false);
    await setAreaRo('clientes', false);
    await ctxCb3.close();
  }
} finally {
  await nav.close();
  await sim.fechar();
}

process.stdout.write(`\nResumo Playwright Ideias: ${total - falhas}/${total} passaram, ${falhas} falhas. Prints em ${SAIDA}\n`);
if (falhas > 0) process.exit(1);
