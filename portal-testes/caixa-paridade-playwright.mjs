#!/usr/bin/env node
// E2E + auditoria visual/responsiva da paridade completa da Caixa do CorpPane com o Orquestrador.
// Matriz: 360 / 390 / 430 / 1440 × claro / escuro (zero overflow, 0 style=, 0 CSP, toque >= 40 px e campos 16 px no mobile),
// mais o estado "entrega pelo servidor desligada" nos dois extremos de largura.
// Uso via a fila de testes:
//   node /srv/exemplo/areas/trabalho/scripts/a fila de testes.mjs -- node portal-testes/caixa-paridade-playwright.mjs --saida /tmp/caixa-paridade-prints

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/caixa-paridade-prints';
const LARGURAS = (argDe('--larguras') || '360,390,430,1440').split(',').map(Number).filter((x) => x >= 320);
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
function conferir(ok, msg) {
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const { chromium } = await carregarPlaywright();
const sim = criarServidorN3a();
const alvo = await sim.escutar(0, '127.0.0.1');
const senha = sim.credenciais.senha;
const navegador = await chromium.launch({ args: ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream'] });

const CENARIO_ROTEADO = {
  eu: {
    modelo: 'jev',
    esforco: 'low',
    modelo_tarefa: '',
    esforco_tarefa: '',
    considerar_abertas: false,
    entrega_servidor: true,
    auto_retomar: true,
    gancho_turno: true,
    permissao: 'auto',
  },
  roteador: {
    ligado: true,
    opcoes: {
      modelos_roteador: [
        { valor: 'jev', nome: 'JEV (sem modelo)' },
        { valor: 'haiku', nome: 'Claude Haiku' },
        { valor: 'sonnet', nome: 'Claude Sonnet' },
        { valor: 'codex/gpt-5.4', nome: 'Codex · GPT-5.4' },
      ],
      modelos_tarefa: [
        { valor: 'sonnet', nome: 'Claude Sonnet' },
        { valor: 'opus', nome: 'Claude Opus' },
        { valor: 'codex/gpt-5.4', nome: 'Codex · GPT-5.4' },
      ],
      esforcos: [
        { valor: 'low', nome: 'Baixo' },
        { valor: 'medium', nome: 'Médio' },
        { valor: 'high', nome: 'Alto' },
        { valor: 'xhigh', nome: 'Máximo' },
      ],
      esforcos_por_agente: {
        claude: ['low', 'medium', 'high'],
        codex: ['low', 'medium', 'high', 'xhigh'],
      },
    },
  },
  funcionarios: [
    { id: 10, slug: 'front-ui', nome: 'Especialista Frontend', modelo_efetivo: { modelo: 'opus', esforco: 'high' }, ativo: true },
    { id: 11, slug: 'dev-infra', nome: 'Engenheiro Infra', modelo_efetivo: { modelo: 'codex/gpt-5.4', esforco: 'xhigh' }, ativo: true },
  ],
  desktopNos: [
    { id: 4, nome: 'Workstation-Leo', slug: 'workstation-leo', estado: 'online', online: true },
    { id: 5, nome: 'Notebook-Viagem', slug: 'notebook', estado: 'offline', online: false },
  ],
  contas: [
    { conta_id: 'cnt-claude-pro', apelido: 'Claude Pro Leo', provedor: 'claude', estado_conta: 'pronta', padrao: true, pausada: false, pode: { usar: true } },
    { conta_id: 'cnt-codex-work', apelido: 'Codex Empresa', provedor: 'codex', estado_conta: 'pronta', padrao: false, pausada: false, pode: { usar: true } },
    { conta_id: 'cnt-pausada', apelido: 'Claude Reserva', provedor: 'claude', estado_conta: 'pronta', padrao: false, pausada: true, pode: { usar: true } },
  ],
  itens: [
    {
      id: 90,
      origem: 'caixa',
      texto: 'Revisar alinhamento dos botões da Caixa no mobile',
      estado: 'erro',
      quem: '@front-ui',
      modelo_tarefa: 'opus',
      esforco_tarefa: 'high',
      motivo: 'tempo esgotado',
      erro: 'Roteador sem resposta na tentativa anterior.',
    },
  ],
  agentesVazios: true,
};

async function configurarCenario(cfg) {
  const r = await fetch(`${alvo}/_n3a/caixa-orq`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(cfg),
  });
  if (!r.ok) throw new Error(`_n3a/caixa-orq HTTP ${r.status}`);
}

async function lerRegistro() {
  const r = await fetch(`${alvo}/_n3a/registro`);
  const d = await r.json();
  return d.registro || [];
}

async function contexto(largura, tema) {
  const altura = largura <= 430 ? 844 : 900;
  const ctx = await navegador.newContext({
    baseURL: alvo,
    viewport: { width: largura, height: altura },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: largura <= 430,
    isMobile: largura <= 430,
    permissions: ['microphone'],
  });
  const page = await ctx.newPage();
  const csp = [];
  await page.exposeFunction('__cspCaixa', (v) => csp.push(v));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      try { window.__cspCaixa({ diretiva: e.violatedDirective, bloqueado: e.blockedURI }); } catch { /* ignora */ }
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

async function medirCaixa(page, largura, rotulo) {
  const m = await page.evaluate(() => {
    const doc = document.documentElement;
    const transborda = doc.scrollWidth > window.innerWidth + 1;
    const comStyleEls = [...document.querySelectorAll('[style]')].map((el) => `${el.tagName}#${el.id}.${el.className}=${el.getAttribute('style')}`);
    const comStyle = comStyleEls.length;
    const pequenos = [];
    const fontesPequenas = [];
    const raiz = document.querySelector('#vista-caixa');
    if (raiz) {
      const alvos = raiz.querySelectorAll('.compor button, .compor select, .compor input[type="datetime-local"], .compor summary, .caixa-orq-forcar, .caixa-ajustes-chk, .caixa-item-acoes button');
      for (const el of alvos) {
        const r = el.getBoundingClientRect();
        if (!r.width || !r.height || el.closest('[hidden]')) continue;
        if (r.height < 39.5) pequenos.push(`${el.tagName}.${el.className}:${Math.round(r.height)}`);
      }
      const campos = raiz.querySelectorAll('.compor select, .compor input[type="datetime-local"], .compor textarea');
      for (const el of campos) {
        const r = el.getBoundingClientRect();
        if (!r.width || !r.height || el.closest('[hidden]')) continue;
        const fs = parseFloat(getComputedStyle(el).fontSize);
        if (fs < 15.5) fontesPequenas.push(`${el.name || el.tagName}:${fs}`);
      }
    }
    return { transborda, comStyle, comStyleEls, pequenos, fontesPequenas };
  });
  conferir(!m.transborda, `${rotulo}: sem rolagem horizontal`);
  conferir(m.comStyle === 0, `${rotulo}: 0 atributo style (C-8)${m.comStyle ? ` (${m.comStyleEls.slice(0, 3).join('; ')})` : ''}`);
  if (largura <= 430) {
    conferir(m.pequenos.length === 0, `${rotulo}: alvos de toque >= 40 px${m.pequenos.length ? ` (${m.pequenos.slice(0, 5).join(', ')})` : ''}`);
    conferir(m.fontesPequenas.length === 0, `${rotulo}: campos >= 16 px no mobile${m.fontesPequenas.length ? ` (${m.fontesPequenas.join(', ')})` : ''}`);
  }
}

try {
  await configurarCenario(CENARIO_ROTEADO);

  // -------------------------------------------------------------------------
  // 1. Fluxos funcionais completos em Desktop 1440 claro
  // -------------------------------------------------------------------------
  {
    const { ctx, page, csp, erros } = await contexto(1440, 'claro');
    try {
      await entrar(page);
      await page.goto('/caixa');
      await page.locator('#vista-caixa .caixa-orq-escolhas:not([hidden])').waitFor({ timeout: 10000 });

      // Ditar visível imediatamente sem focar o textarea
      conferir(await page.locator('#vista-caixa [data-acao="ditar"]').isVisible(), 'Caixa: botão Ditar visível ao carregar (sem foco)');

      // @ Funcionário + avatar 16x16 ao escolher e ao digitar @slug
      const opsFunc = await page.locator('#vista-caixa select[name="funcionario"] option').evaluateAll((els) => els.map((e) => e.value));
      conferir(opsFunc.includes('') && opsFunc.includes('10') && opsFunc.includes('11') && opsFunc.includes('__direto__'), `Caixa: seletor @funcionário completo (${opsFunc.join(',')})`);

      await page.locator('#compor-texto').fill('@fr');
      await page.locator('#caixa-paleta:not([hidden])').waitFor({ timeout: 5000 });
      const textoPal = await page.locator('#caixa-paleta').innerText();
      conferir(textoPal.includes('@front-ui'), 'Caixa: paleta @ cai para /api/orq/equipe quando /api/v1/equipe/agentes está vazio');
      await page.keyboard.press('Enter');
      await esperar(150);
      conferir(await page.locator('#vista-caixa .caixa-orq-av:not([hidden]) canvas.av').count() === 1, 'Caixa: digitar @front-ui mostra prévia de avatar 16x16');

      // Onde: VPS + S-22 autorizado (no-estacao, sem no-servidor-bia) + PCs pareados
      const opsOnde = await page.locator('#vista-caixa select[name="onde"] option').evaluateAll((els) => els.map((e) => ({ v: e.value, t: e.textContent })));
      conferir(
        opsOnde.some((o) => o.v === '')
        && opsOnde.some((o) => o.v === 'no:no-estacao')
        && !opsOnde.some((o) => o.v.includes('no-servidor-bia'))
        && opsOnde.some((o) => o.v === 'pc:4' && o.t.includes('online')),
        `Caixa: seletor Onde tem VPS + S-22 + PC (${opsOnde.map((o) => o.v).join(',')})`,
      );

      // Modelo + Esforço filtrando por agente + Forçar condicional
      conferir(await page.locator('#vista-caixa .caixa-orq-forcar').isHidden(), 'Caixa: Forçar oculto sem modelo/esforço selecionado');
      await page.locator('#vista-caixa select[name="modelo_tarefa"]').selectOption('opus');
      await esperar(150);
      const esfsClaude = await page.locator('#vista-caixa select[name="esforco_tarefa"] option').evaluateAll((els) => els.map((e) => e.value));
      conferir(esfsClaude.includes('high') && !esfsClaude.includes('xhigh'), `Caixa: esforço filtrado para Claude (${esfsClaude.join(',')})`);
      conferir(await page.locator('#vista-caixa .caixa-orq-forcar').isVisible(), 'Caixa: Forçar aparece ao escolher modelo');
      await page.locator('#vista-caixa input[name="forcar_modelo"]').check();

      // Conta dentro de Opções oculta Perfil legado e desabilita conta pausada
      await page.locator('#vista-caixa [data-acao="compor-opcoes"]').click();
      await page.locator('#vista-caixa select[name="conta_id"]').waitFor({ timeout: 3000 });
      const contaPausadaDesab = await page.locator('#vista-caixa select[name="conta_id"] option[value="cnt-pausada"]').evaluate((el) => Boolean(el.disabled));
      const perfilOculto = await page.locator('#vista-caixa select[name="perfil"]').isHidden();
      conferir(contaPausadaDesab && perfilOculto, 'Caixa: Opções mostra Conta (pausada desabilitada) no lugar do Perfil legado');
      await page.locator('#vista-caixa select[name="conta_id"]').selectOption('cnt-claude-pro');

      // Envia pedido roteado com @front-ui + opus + Forçar + conta_id
      await page.locator('#vista-caixa select[name="funcionario"]').selectOption('10');
      await page.locator('#compor-texto').fill('Validar contraste no tema escuro');
      await page.locator('#vista-caixa [data-acao="mandar-pedido"]').click();
      await esperar(400);
      const reg1 = await lerRegistro();
      const postItem = reg1.find((r) => r.metodo === 'POST' && r.caminho === '/api/orq/itens');
      conferir(
        Boolean(postItem && postItem.corpo.funcionario_id === 10 && postItem.corpo.modelo_tarefa === 'opus' && postItem.corpo.forcar_modelo === true && postItem.corpo.conta_id === 'cnt-claude-pro'),
        'Caixa: POST /api/orq/itens enviou funcionario_id, modelo_tarefa, forcar_modelo e conta_id',
      );
      conferir(!(await page.locator('#vista-caixa input[name="forcar_modelo"]').isChecked()), 'Caixa: Forçar reseta após envio');

      // Item roteado com erro + botão "Rotear de novo"
      await page.locator('#vista-caixa [data-orq-item="90"] [data-acao="rotear-de-novo"]').click();
      await esperar(300);
      const reg2 = await lerRegistro();
      conferir(reg2.some((r) => r.caminho === '/api/orq/itens/90/destinar' && r.corpo.rotear === true), 'Caixa: Rotear de novo chama POST /api/orq/itens/90/destinar');

      // Agendar inline: atalho + repetir Todo dia + dias seg-sex -> botão vira "Agendar" e envia epoch ms inteiro
      await page.locator('#vista-caixa [data-acao="agendar"]').click();
      await page.locator('#vista-caixa .caixa-quando:not([hidden])').waitFor({ timeout: 3000 });
      await page.locator('#vista-caixa .caixa-quando [data-atalho="1 h"]').click();
      await page.locator('#vista-caixa .caixa-quando select[name="repetir"]').selectOption('1440');
      await page.locator('#vista-caixa .caixa-quando [data-dia="0"]').click();
      await page.locator('#vista-caixa .caixa-quando [data-dia="6"]').click();
      const txtBt = (await page.locator('#vista-caixa [data-acao="mandar-pedido"]').innerText()).trim();
      conferir(txtBt === 'Agendar', `Caixa: botão principal muda para "Agendar" com horário preenchido (${txtBt})`);
      await page.locator('#compor-texto').fill('Conferir fila diária');
      await page.locator('#vista-caixa [data-acao="mandar-pedido"]').click();
      await esperar(400);
      const reg3 = await lerRegistro();
      const postAg = reg3.find((r) => r.metodo === 'POST' && r.caminho === '/api/v1/agenda/agendados');
      conferir(
        Boolean(postAg && Number.isInteger(postAg.corpo.quando) && postAg.corpo.repetir === 1440 && postAg.corpo.dias === '12345'),
        'Caixa: Agendar inline envia quando em epoch ms inteiro + repetir=1440 + dias="12345"',
      );
      conferir(await page.locator('#vista-caixa .caixa-agendou:not([hidden])').count() === 1, 'Caixa: aviso pós-agendamento com atalho para Agenda');

      // Ajustes do roteador: abre <details>, confere disabled de esforço no JEV e a trava da entrega pelo servidor
      await page.locator('#vista-caixa .caixa-ajustes > summary').click();
      await esperar(150);
      conferir(await page.locator('#vista-caixa select[name="rot_esforco"]').isDisabled(), 'Ajustes: esforço desabilitado com roteador JEV');
      await page.locator('#vista-caixa select[name="rot_modelo"]').selectOption('sonnet');
      await esperar(200);
      conferir(!(await page.locator('#vista-caixa select[name="rot_esforco"]').isDisabled()), 'Ajustes: esforço habilita com Claude Sonnet');
      // Entrega pelo servidor ligada: interruptor marcado e travado (o portal não entrega pela janela), sem aviso
      const chkEntrega = page.locator('#vista-caixa input[name="entrega_servidor"]');
      conferir(await chkEntrega.isChecked() && await chkEntrega.isDisabled(), 'Ajustes: "Entregar sem precisar desta janela" marcado e travado');
      const rotEntrega = await page.locator('#vista-caixa .caixa-ajustes-chk', { has: page.locator('input[name="entrega_servidor"]') }).innerText();
      conferir(rotEntrega.includes('(sempre ligado)'), `Ajustes: rótulo diz que a entrega fica sempre ligada (${rotEntrega.trim()})`);
      conferir(await page.locator('#vista-caixa .caixa-ajustes-nota[data-nota="entrega"]').isHidden(), 'Ajustes: sem aviso de entrega com o servidor entregando');
      conferir(!(await page.locator('#vista-caixa input[name="auto_retomar"]').isDisabled()), 'Ajustes: auto_retomar liberado com a entrega pelo servidor');
      await page.locator('#vista-caixa select[name="permissao"]').selectOption('manual');
      await esperar(200);
      const notaPerm = await page.locator('#vista-caixa .caixa-ajustes-nota:not([data-nota])').innerText();
      conferir(notaPerm.includes('Perguntar sempre'), `Ajustes: nota de permissões atualiza (${notaPerm})`);
      const reg4 = await lerRegistro();
      conferir(reg4.some((r) => r.caminho === '/api/orq/configurar' && r.corpo.permissao === 'manual'), 'Ajustes: persiste via POST /api/orq/configurar');
      conferir(!reg4.some((r) => r.caminho === '/api/orq/configurar' && r.corpo.entrega_servidor === false), 'Ajustes: a tela nunca manda entrega_servidor = false');

      // Print desktop completo com Agendar + Ajustes abertos para inspeção visual
      await page.locator('#vista-caixa [data-acao="agendar"]').click();
      await page.locator('#vista-caixa .caixa-quando [data-atalho="amanhã 9h"]').click();
      await page.locator('#vista-caixa .caixa-quando select[name="repetir"]').selectOption('1440');
      await esperar(150);
      await page.screenshot({ path: join(SAIDA, 'caixa-1440-claro-completo.png'), fullPage: false });

      conferir(csp.length === 0, `Desktop claro: 0 violações de CSP (${csp.length})`);
      conferir(erros.length === 0, `Desktop claro: 0 erros de página (${erros.join('; ')})`);
    } finally {
      await ctx.close();
    }
  }

  // -------------------------------------------------------------------------
  // 2. Matriz visual e de responsividade: 360 / 390 / 430 / 1440 × claro / escuro
  // -------------------------------------------------------------------------
  await configurarCenario(CENARIO_ROTEADO);
  for (const largura of LARGURAS) {
    for (const tema of ['claro', 'escuro']) {
      const { ctx, page, csp, erros } = await contexto(largura, tema);
      try {
        await entrar(page);
        await page.goto('/caixa');
        await page.locator('#vista-caixa .caixa-orq-escolhas:not([hidden])').waitFor({ timeout: 10000 });
        await page.locator('#vista-caixa select[name="modelo_tarefa"]').selectOption('opus');
        await page.locator('#vista-caixa [data-acao="agendar"]').click();
        await page.locator('#vista-caixa .caixa-quando [data-atalho="1 h"]').click();
        await page.locator('#vista-caixa .caixa-quando select[name="repetir"]').selectOption('1440');
        await page.locator('#vista-caixa .caixa-ajustes > summary').click();
        await esperar(200);
        await medirCaixa(page, largura, `${largura}px-${tema}`);
        await page.screenshot({ path: join(SAIDA, `caixa-${largura}-${tema}.png`), fullPage: false });
        conferir(csp.length === 0, `${largura}px-${tema}: 0 CSP`);
        conferir(erros.length === 0, `${largura}px-${tema}: 0 erros`);
      } finally {
        await ctx.close();
      }
    }
  }

  // -------------------------------------------------------------------------
  // 3. Entrega pelo servidor desligada (só por API ou legado): aviso, só liga pela tela e trava depois de ligar
  // -------------------------------------------------------------------------
  const extremos = [...new Set([LARGURAS[0], LARGURAS[LARGURAS.length - 1]])];
  for (const largura of extremos) {
    await configurarCenario({ ...CENARIO_ROTEADO, eu: { ...CENARIO_ROTEADO.eu, entrega_servidor: false } });
    const rotulo = `${largura}px-entrega-desligada`;
    const { ctx, page, csp, erros } = await contexto(largura, 'claro');
    try {
      await entrar(page);
      await page.goto('/caixa');
      await page.locator('#vista-caixa .caixa-orq-escolhas:not([hidden])').waitFor({ timeout: 10000 });
      await page.locator('#vista-caixa .caixa-ajustes > summary').click();
      await esperar(200);
      const chk = page.locator('#vista-caixa input[name="entrega_servidor"]');
      const auto = page.locator('#vista-caixa input[name="auto_retomar"]');
      const nota = page.locator('#vista-caixa .caixa-ajustes-nota[data-nota="entrega"]');
      const resumo = page.locator('#vista-caixa .caixa-ajustes-resumo');
      conferir(!(await chk.isChecked()) && !(await chk.isDisabled()), `${rotulo}: interruptor desmarcado e liberado pra ligar`);
      const txtNota = (await nota.isVisible()) ? await nota.innerText() : '';
      conferir(txtNota.startsWith('Entrega pelo servidor desligada'), `${rotulo}: aviso visível (${txtNota})`);
      conferir(await auto.isDisabled(), `${rotulo}: auto_retomar sem efeito`);
      conferir((await resumo.innerText()).includes('entrega desligada'), `${rotulo}: resumo diz "entrega desligada"`);
      await medirCaixa(page, largura, rotulo);
      await nota.scrollIntoViewIfNeeded();
      await page.screenshot({ path: join(SAIDA, `caixa-${largura}-entrega-desligada.png`), fullPage: false });

      const antes = (await lerRegistro()).length;
      if (largura > 430) {
        // teclado: o interruptor trava com o foco dentro, e o foco segue para a opção que acabou de liberar
        await chk.focus();
        await page.keyboard.press('Space');
      } else {
        await chk.check();
      }
      await esperar(300);
      conferir(await chk.isChecked() && await chk.isDisabled(), `${rotulo}: ligou, marcou e travou`);
      conferir(await nota.isHidden(), `${rotulo}: aviso some depois de ligar`);
      conferir(!(await auto.isDisabled()), `${rotulo}: auto_retomar volta a valer`);
      conferir((await resumo.innerText()).includes('entrega sem a janela'), `${rotulo}: resumo volta a "entrega sem a janela"`);
      if (largura > 430) {
        const foco = await page.evaluate(() => (document.activeElement && document.activeElement.getAttribute('name')) || '');
        conferir(foco === 'auto_retomar', `${rotulo}: foco do teclado segue para auto_retomar (${foco || 'body'})`);
      }
      // o simulado anota a mesma chamada duas vezes (o registro geral das rotas e o da própria rota)
      const novos = (await lerRegistro()).slice(antes).filter((r) => r.caminho === '/api/orq/configurar');
      conferir(
        novos.length > 0 && novos.every((r) => JSON.stringify(r.corpo) === '{"entrega_servidor":true}'),
        `${rotulo}: POST /api/orq/configurar só com entrega_servidor = true (${JSON.stringify(novos.map((r) => r.corpo))})`,
      );
      conferir(csp.length === 0, `${rotulo}: 0 CSP`);
      conferir(erros.length === 0, `${rotulo}: 0 erros (${erros.join('; ')})`);
    } finally {
      await ctx.close();
    }
  }
} finally {
  await navegador.close();
  await sim.fechar();
}

process.stdout.write(`\nTotal de falhas: ${falhas}\n`);
if (falhas > 0) process.exit(1);
