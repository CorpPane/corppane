#!/usr/bin/env node
// CorpPane · Prova real no Chromium de limpeza de pedidos SSH antigos em Por ti › Permissões / Envios:
// desktop 1440×900 e celular 390×844, claro e escuro OKLCH.
//
// Uso:
//   node portal-testes/limpar-ssh-antigos-playwright.mjs --saida <dir> [--antes]

import { mkdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '';
const MODO_ANTES = argv.includes('--antes');
if (SAIDA) mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback */ }
  return createRequire(import.meta.url)('playwright');
}

function chromeLocal() {
  if (process.env.PLAYWRIGHT_CHROME_PATH && existsSync(process.env.PLAYWRIGHT_CHROME_PATH)) {
    return process.env.PLAYWRIGHT_CHROME_PATH;
  }
  for (const p of [
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
  ]) {
    if (existsSync(p)) return p;
  }
  return undefined;
}

const ENVIOS_SSH_CENARIO = () => {
  const agoraS = Math.floor(Date.now() / 1000);
  return [
    {
      id: 'sp24_a0825b0dc3fc90d9962b784d',
      titulo: 'Executar comando em gcp-vps-us1-us-east1',
      canal: 'servidor_ssh',
      destino: 'gcp-vps-us1-us-east1',
      servidor_id: 'srv_209013897279dec0c293516d',
      servidor_slug: 'gcp-vps-us1-us-east1',
      servidor_nome: 'GCP vps-us1',
      ambiente: 'producao',
      acao: 'executar',
      operacao: 'executar',
      previa: "hostname; uname -a; ls -la /opt/feedofertas/ 2>&1; systemctl status feedofertas --no-pager 2>&1 | head -35",
      conteudo_cru: "hostname; uname -a; ls -la /opt/feedofertas/ 2>&1; systemctl status feedofertas --no-pager 2>&1 | head -35",
      motivos: ['comando_desconhecido'],
      nivel_acao: 3,
      agente: 'antigravity',
      conversa_id: 105901,
      sessao: null,
      area: 'trabalho',
      criado_em: agoraS - 46 * 3600,
      vence_em: agoraS + 3650 * 86400,
      situacao: 'pendente',
      resumo: 'hmac-sp24-1',
      pode_responder: true,
    },
    {
      id: 'sp24_947adeec3d1057397c89d017',
      titulo: 'Executar comando em gcp-vps-us1-us-east1',
      canal: 'servidor_ssh',
      destino: 'gcp-vps-us1-us-east1',
      servidor_id: 'srv_209013897279dec0c293516d',
      servidor_slug: 'gcp-vps-us1-us-east1',
      servidor_nome: 'GCP vps-us1',
      ambiente: 'producao',
      acao: 'executar',
      operacao: 'executar',
      previa: 'hostname; ls -ld /srv/corppane/areas/trabalho',
      conteudo_cru: 'hostname; ls -ld /srv/corppane/areas/trabalho',
      motivos: ['comando_desconhecido'],
      nivel_acao: 3,
      agente: 'release',
      conversa_id: 105810,
      sessao: null,
      area: 'trabalho',
      criado_em: agoraS - 52 * 3600,
      vence_em: agoraS + 3650 * 86400,
      situacao: 'pendente',
      resumo: 'hmac-sp24-2',
      pode_responder: true,
    },
    {
      id: 'sp24_917f6c2619019c655b1b09eb',
      titulo: 'Executar comando em kvm4',
      canal: 'servidor_ssh',
      destino: 'kvm4',
      servidor_id: 'srv_cc4198d0c8e096d0d1273d56',
      servidor_slug: 'kvm4',
      servidor_nome: 'KVM4',
      ambiente: 'producao',
      acao: 'executar',
      operacao: 'executar',
      previa: 'docker ps --format "{{.Names}} {{.Status}}"',
      conteudo_cru: 'docker ps --format "{{.Names}} {{.Status}}"',
      motivos: ['comando_desconhecido'],
      nivel_acao: 3,
      agente: 'dev-bot',
      conversa_id: 105195,
      sessao: null,
      area: 'trabalho',
      criado_em: agoraS - 85 * 3600,
      vence_em: agoraS + 3650 * 86400,
      situacao: 'pendente',
      resumo: 'hmac-sp24-3',
      pode_responder: true,
    },
    {
      id: 'sp24_novo_recente_0123456789',
      titulo: 'Executar comando em bot-pg-sp',
      canal: 'servidor_ssh',
      destino: 'bot-pg-sp',
      servidor_id: 'srv_e3c5ba12d02fbdfa0a7fe454',
      servidor_slug: 'bot-pg-sp',
      servidor_nome: 'Bot PG SP',
      ambiente: 'producao',
      acao: 'executar',
      operacao: 'executar',
      previa: 'uptime && df -h /',
      conteudo_cru: 'uptime && df -h /',
      motivos: ['comando_desconhecido'],
      nivel_acao: 3,
      agente: 'dev-bot',
      conversa_id: 106310,
      sessao: null,
      area: 'trabalho',
      criado_em: agoraS - 15 * 60,
      vence_em: agoraS + 3650 * 86400,
      situacao: 'pendente',
      resumo: 'hmac-sp24-4',
      pode_responder: true,
    },
  ];
};

let total = 0;
let falhas = 0;
const { chromium } = await carregarPlaywright();
const execPath = chromeLocal();
const browser = await chromium.launch(execPath ? { executablePath: execPath } : {});

async function passada(nome, largura, altura, tema) {
  const linhas = [];
  const conferir = (ok, msg) => {
    total++;
    if (!ok) falhas++;
    linhas.push(`${ok ? 'ok  ' : 'FALHA'} ${nome}: ${msg}`);
  };
  const celular = largura <= 720;
  const sim = criarServidorN3a();
  const alvo = await sim.escutar();
  await fetch(`${alvo}/_n3a/rotinas-pendentes`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rotinas: [], teto: 25, total: 0, envios: ENVIOS_SSH_CENARIO() }),
  });

  const ctx = await browser.newContext({
    viewport: { width: largura, height: altura },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: celular,
  });
  const page = await ctx.newPage();
  page.setDefaultTimeout(10000);
  const erros = [];
  page.on('pageerror', (e) => erros.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() === 'error' && !/status of (401|404)/.test(m.text())) erros.push(m.text());
  });

  const pref = MODO_ANTES ? 'antes' : 'depois';
  const print = async (arquivo) => {
    if (!SAIDA) return;
    await page.screenshot({ path: join(SAIDA, `${pref}-${arquivo}-${nome}.png`), caret: 'initial' });
  };

  try {
    await page.addInitScript((t) => { try { localStorage.setItem('portal.tema', t); } catch {} }, tema);
    await page.goto(`${alvo}/por-ti`, { waitUntil: 'domcontentloaded' });
    await page.locator('#acesso input[name="pessoa"]').fill('ana');
    await page.locator('#acesso input[name="senha"]').fill(sim.credenciais.senha);
    await page.locator('#acesso button[type="submit"]').first().click();
    await page.locator('#casca:not([hidden])').waitFor();

    await page.locator('#vista-porti [data-subvista="permissoes"]').click();
    await page.locator('#vista-porti [data-envio="sp24_a0825b0dc3fc90d9962b784d"]').waitFor();
    await page.waitForTimeout(150);

    const m = await page.evaluate(() => {
      const doc = document.documentElement;
      const sec = document.querySelector('#vista-porti [data-secao-porti="permissoes"]') || document.querySelector('#vista-porti');
      const bts = [...sec.querySelectorAll('.n3a-ssh-faixa button')].filter((b) => b.getBoundingClientRect().width > 0);
      return {
        sw: doc.scrollWidth,
        cw: doc.clientWidth,
        inline: document.querySelectorAll('[style]').length,
        baixos: bts.filter((b) => b.getBoundingClientRect().height < 43.5).map((b) => `${b.textContent.trim()}=${b.getBoundingClientRect().height.toFixed(1)}`),
      };
    });
    conferir(m.sw <= m.cw, `0 overflow-x (${m.sw} <= ${m.cw})`);
    conferir(m.inline === 0, `0 atributo style (veio ${m.inline})`);
    await print('01-permissoes');

    if (!MODO_ANTES) {
      if (celular) conferir(m.baixos.length === 0, `faixa SSH mobile >= 44px (${m.baixos.join(', ') || 'ok'})`);
      const faixa = page.locator('#vista-porti .n3a-ssh-faixa');
      conferir(await faixa.isVisible(), 'faixa Limpar SSH antigos visível em Permissões');
      const txtFaixa = await faixa.innerText();
      conferir(txtFaixa.includes('3 com mais de 24 h'), `faixa mostra 3 antigos (>24h): ${txtFaixa}`);

      const seloAntigo = page.locator('[data-envio="sp24_a0825b0dc3fc90d9962b784d"] .n3a-ssh-antigo');
      conferir(await seloAntigo.isVisible(), 'cartão antigo (46h) mostra selo Antigo');
      const seloNovo = page.locator('[data-envio="sp24_novo_recente_0123456789"] .n3a-ssh-antigo');
      conferir((await seloNovo.count()) === 0, 'cartão recente (15 min) NÃO mostra selo Antigo');

      // Abre diálogo de prévia
      await page.locator('#vista-porti [data-acao="porti-limpar-ssh"]').first().click();
      const dlg = page.locator('dialog.limpeza-ssh-dlg[open]');
      await dlg.waitFor();
      await page.locator('dialog.limpeza-ssh-dlg [data-ssh-limpar-confirmar]:not([disabled])').waitFor();
      const dlgTxt = await dlg.innerText();
      conferir(dlgTxt.includes('gcp-vps-us1-us-east1') && dlgTxt.includes('kvm4'), 'prévia lista servidores afetados');
      await print('02-dialogo');

      // Confirma limpeza dos antigos (>24h)
      await page.locator('dialog.limpeza-ssh-dlg [data-ssh-limpar-confirmar]').click();
      await page.locator('[data-envio="sp24_a0825b0dc3fc90d9962b784d"]').waitFor({ state: 'detached' });
      conferir((await page.locator('#vista-porti [data-envio-canal="servidor_ssh"]').count()) === 1, 'restou apenas o pedido SSH recente (15 min)');
      conferir(await page.locator('[data-envio="sp24_novo_recente_0123456789"]').isVisible(), 'pedido recente preservado');
      await print('03-pos-limpeza');
    }

    conferir(erros.length === 0, `0 erros JS/console (${erros.join('; ') || 'ok'})`);
  } finally {
    await ctx.close();
    await sim.fechar();
  }
  console.log(linhas.join('\n'));
}

try {
  for (const p of [
    ['desktop-claro', 1440, 900, 'claro'],
    ['desktop-escuro', 1440, 900, 'escuro'],
    ['celular-claro', 390, 844, 'claro'],
    ['celular-escuro', 390, 844, 'escuro'],
  ]) {
    await passada(...p);
  }
} finally {
  await browser.close();
}

console.log(`\nResumo (${MODO_ANTES ? 'ANTES' : 'DEPOIS'}): ${total - falhas}/${total} OK, ${falhas} falha(s).`);
if (falhas > 0) process.exit(1);
