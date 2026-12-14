#!/usr/bin/env node
//  (Leo): Por ti e Caixa em painel estreito (vista dividida) e faixa com 25 abas.
// Desktop 1440 × 900 com a vista dividida: o painel da esquerda é forçado a 400 px e a 320 px (a janela
// continua larga, então nenhuma media query de viewport dispara, como no print do Leo). Confere:
//   - Por ti (todas as sub-abas) e Caixa: nenhum elemento passa do lado direito do pai, nenhum bloco tem
//     conteúdo vazando (scrollWidth > clientWidth fora de rolagem própria) e cada `ul.lista` cabe;
//   - faixa com 25 abas no painel da direita (divisória 70/30, ~360 px): largura mínima legível, nenhuma aba sobre a outra, filhos dentro da aba,
//     a aba ativa inteira dentro da faixa (inclusive depois de ativar a 1ª e a última pela lista)
//     e os botões de ação fora da faixa, à direita.
// Prints no desktop dividido e no celular (390 × 844) em --saida.
//
// Uso: node portal-testes/porti-abas-estreito.mjs [--web <pasta web>] [--saida <dir>] [--rotulo depois]
// (--web aponta para outra árvore, por exemplo a de c2331c4, para tirar o "antes"; sai com 1 se falhar.)

import { mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/porti-abas-estreito';
const ROTULO = argDe('--rotulo') || 'depois';
const WEB = argDe('--web') ? resolve(argDe('--web')) : undefined;
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* tenta require */ }
  return createRequire(import.meta.url)('playwright');
}

let falhas = 0;
function conferir(ok, msg) {
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

const CAMINHO = 'crates/servico/web/ativos/js/lazy/n3a-porti-caminho-muito-comprido-sem-espaco-nenhum-para-quebrar.js';
const LONGO = `A 4ª carga da busca PASSOU em todos os estágios. Pra ligar o inline: \`/setinline\` → @EmpresaExemploBot → \`TG_INLINE=ligado_com_feedback_habilitado_no_botfather\` e o caminho \`${CAMINHO}\`. Ligo?`;
const OPCOES = [
  'Ligar: eu faço o BotFather e você sobe TG_INLINE ligado (Recomendado, com feedback inline habilitado)',
  'Ainda não: deixa o inline desligado por agora até a 5ª carga da busca passar',
];

const sim = criarServidorN3a(WEB ? { pasta: WEB } : {});
const alvo = await sim.escutar(0, '127.0.0.1');
const simPost = async (rota, corpo = {}) => (await fetch(`${alvo}/_sim/${rota}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(corpo) })).json();

// Dados longos em todos os cartões: dúvida do Orquestrador, dúvida/aviso/envio do núcleo, permissão,
// conversa parada e pedido da Caixa.
const sLonga = (await simPost('cenario', { nome: 'abrir-sessao-teste', titulo: `Corrigir ${CAMINHO} e ${CAMINHO}` })).sessao;
await simPost('permissao', {
  sessao: sLonga,
  opcoes: {
    titulo: `Escrever /home/ana/projetos/${CAMINHO}`,
    caminhos: [{ caminho: `/home/ana/projetos/${CAMINHO}`, fora_da_pasta: false }],
    opcoes: [
      { opcao: 'allow_once', nome: `Permitir uma vez a escrita em ${CAMINHO}`, tipo: 'permitir_uma_vez' },
      { opcao: 'reject_once', nome: 'Negar uma vez e explicar ao agente por que a escrita não pode acontecer agora', tipo: 'negar_uma_vez' },
    ],
  },
});
const sParada = (await simPost('cenario', { nome: 'abrir-sessao-teste', titulo: `Parada em ${CAMINHO}` })).sessao;
{
  const s = sim.mundo.sessoes.get(sParada);
  if (s) sim.mundo.mudarEstado(s, 'erro');
}
await simPost('cenario', { nome: 'orq_duvida' });
for (const d of sim.mundo.orqPorArea.get('trabalho')?.duvidas || []) {
  d.id = 1650;
  d.pergunta = LONGO;
  d.opcoes = JSON.stringify(OPCOES);
}
const n3a = sim.n3a.estado;
n3a.duvidas.unshift({ id: 'd-longa', titulo: LONGO, agente: 'claude', criada_em: new Date().toISOString(), respondida: false, opcoes: OPCOES });
n3a.avisos.unshift({ id: 'a-longo', titulo: `Aviso sobre ${CAMINHO}`, texto: LONGO, criado_em: new Date().toISOString(), lido: false, nivel: 'alerta' });
n3a.envios.unshift({ id: 'e-longo', titulo: `Envio de ${CAMINHO}`, canal: 'email', destino: `relatorio-${'x'.repeat(60)}@exemplo.invalid`, assunto: LONGO, previa: LONGO, situacao: 'pendente', criado_em: new Date().toISOString() });

const { chromium } = await carregarPlaywright();
const navegador = await chromium.launch();

async function entrar(page) {
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(sim.credenciais.senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
}

const quadro = (page) => page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));

/** Elementos que passam do lado direito do pai ou vazam conteúdo, dentro de `seletor`. */
function medirVazamentos(page, seletor) {
  return page.evaluate((sel) => {
    const raiz = document.querySelector(sel);
    if (!raiz) return { ausente: true, itens: [], listas: [] };
    const rola = (el) => /^(auto|scroll)$/.test(getComputedStyle(el).overflowX);
    const nome = (el) => `${el.tagName.toLowerCase()}${typeof el.className === 'string' && el.className ? `.${el.className.trim().split(/\s+/).join('.')}` : ''}`;
    const itens = [];
    for (const el of raiz.querySelectorAll('*')) {
      if (!el.getClientRects().length || el.closest('[hidden]')) continue;
      const cs = getComputedStyle(el);
      if (cs.position === 'absolute' || cs.position === 'fixed' || el.closest('svg') && el.tagName.toLowerCase() !== 'svg') continue;
      const pai = el.parentElement;
      if (pai && !rola(pai)) {
        const r = el.getBoundingClientRect();
        const q = pai.getBoundingClientRect();
        if (r.right > q.right + 1) itens.push(`${nome(el)} passa ${Math.round(r.right - q.right)} px de ${nome(pai)}`);
      }
      // campo de texto rola por natureza; texto com reticências corta de propósito; o avatar tem a bolinha de presença absoluta de propósito na borda
      const proprio = /^(input|textarea|select)$/i.test(el.tagName) || el.classList.contains('av-casulo') || el.classList.contains('compor-quem-av');
      if (!proprio && !rola(el) && cs.textOverflow !== 'ellipsis' && cs.display !== 'inline' && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1) {
        itens.push(`${nome(el)} vaza (scrollWidth ${el.scrollWidth} > clientWidth ${el.clientWidth})`);
      }
    }
    const listas = [...raiz.querySelectorAll('ul.lista')].filter((l) => l.getClientRects().length)
      .map((l) => ({ sw: l.scrollWidth, cw: l.clientWidth }));
    return { ausente: false, itens, listas };
  }, seletor);
}

async function conferirSemVazamento(page, seletor, rotulo, exigirLista = true) {
  const m = await medirVazamentos(page, seletor);
  conferir(!m.ausente, `${rotulo}: ${seletor} na tela`);
  conferir(m.itens.length === 0, `${rotulo}: nenhum filho passa do pai${m.itens.length ? ` (${m.itens.length}: ${[...new Set(m.itens)].slice(0, 4).join('; ')})` : ''}`);
  conferir((!exigirLista || m.listas.length > 0) && m.listas.every((l) => l.sw <= l.cw), `${rotulo}: ul.lista com scrollWidth <= clientWidth (${m.listas.map((l) => `${l.sw}/${l.cw}`).join(', ')})`);
}

/** Força o painel da esquerda da vista dividida a `px` de largura (janela continua larga). */
async function larguraPainel(page, px, lado = 'esq') {
  await page.evaluate(([w, l]) => {
    const s = document.querySelector('.split-no');
    if (s) s.style.setProperty('grid-template-columns', l === 'esq' ? `${w}px 6px minmax(0, 1fr)` : `minmax(0, 1fr) 6px ${w}px`);
  }, [px, lado]);
  await quadro(page);
  return page.evaluate((l) => {
    const ps = document.querySelectorAll('.split-no > .painel-aba');
    return Math.round(ps[l === 'esq' ? 0 : ps.length - 1]?.getBoundingClientRect().width || 0);
  }, lado);
}
const PAINEL_DIR = '.split-no > .painel-aba:last-child';

async function ativarAba(page, titulo) {
  await page.locator('.split-no > .painel-aba').first().locator(`.aba-nav[title="${titulo}"]`).first().click();
  await quadro(page);
}

async function medirFaixa(page) {
  return page.evaluate(() => {
    const barra = document.querySelector('.split-no > .painel-aba:last-child .barra-abas');
    const faixa = barra.querySelector('.abas-faixa');
    const acoes = barra.querySelector('.barra-abas-acoes');
    const f = faixa.getBoundingClientRect();
    const abas = [...faixa.querySelectorAll('.aba-nav')].map((a) => {
      const r = a.getBoundingClientRect();
      const filhos = [...a.children].filter((c) => c.getClientRects().length).map((c) => c.getBoundingClientRect());
      const ico = a.querySelector(':scope > svg')?.getBoundingClientRect();
      const x = a.querySelector('.aba-fechar')?.getBoundingClientRect();
      return {
        xCruzaIcone: !!(ico && x && x.left < ico.right - 0.5 && ico.left < x.right - 0.5 && x.top < ico.bottom - 0.5 && ico.top < x.bottom - 0.5),
        xMin: x ? Math.min(x.width, x.height) : 0,
        l: r.left, r: r.right, w: r.width, ativa: a.classList.contains('ativa'),
        filhosFora: filhos.filter((c) => c.left < r.left - 0.5 || c.right > r.right + 0.5).length,
      };
    });
    const ativa = abas.find((a) => a.ativa);
    const sobrepostas = abas.slice(1).filter((a, i) => a.l < abas[i].r - 0.5).length;
    return {
      n: abas.length, minW: Math.min(...abas.map((a) => a.w)), sobrepostas,
      filhosFora: abas.reduce((s, a) => s + a.filhosFora, 0),
      xCruzaIcone: abas.filter((a) => a.xCruzaIcone).length, xMin: Math.min(...abas.map((a) => a.xMin)),
      ativaInteira: !!ativa && ativa.l >= f.left - 0.5 && ativa.r <= f.right + 0.5,
      acoesFora: acoes.getBoundingClientRect().left >= f.right - 0.5 && acoes.getBoundingClientRect().right <= barra.getBoundingClientRect().right + 0.5,
      rola: faixa.scrollWidth > faixa.clientWidth, fonte: parseFloat(getComputedStyle(faixa.querySelector('.aba-nav')).fontSize),
    };
  });
}

function conferirFaixa(m, rotulo) {
  conferir(m.minW >= 96, `${rotulo}: toda aba com largura legível >= 96 px (menor ${Math.round(m.minW)} px, ${m.n} abas)`);
  conferir(m.sobrepostas === 0, `${rotulo}: nenhuma aba sobre a outra (${m.sobrepostas})`);
  conferir(m.filhosFora === 0, `${rotulo}: ícone, título e fechar dentro da aba (${m.filhosFora} fora)`);
  conferir(m.xCruzaIcone === 0, `${rotulo}: o X de fechar não cruza o ícone (${m.xCruzaIcone})`);
  conferir(m.xMin >= 24, `${rotulo}: alvo do X >= 24 px (menor ${Math.round(m.xMin)} px)`);
  conferir(m.ativaInteira, `${rotulo}: aba ativa inteira dentro da faixa`);
  conferir(m.acoesFora, `${rotulo}: "+", lista e dividir fixos à direita da faixa`);
  conferir(m.fonte >= 13, `${rotulo}: fonte da aba >= 13 px (${m.fonte})`);
}

try {
  // ---------- Desktop com vista dividida ----------
  {
    const ctx = await navegador.newContext({ baseURL: alvo, viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    const erros = [];
    page.on('pageerror', (e) => erros.push(String(e && e.message)));
    await entrar(page);
    await page.goto('/caixa');
    await page.locator('#vista-caixa').waitFor();
    await page.goto('/por-ti');
    await page.locator('#vista-porti .permissao').first().waitFor({ timeout: 15000 });
    await page.locator('#bt-dividir-painel').click();
    await page.locator('.split-no[data-dir="h"]').waitFor({ timeout: 5000 });
    await ativarAba(page, 'Por ti');
    await page.locator('#vista-porti .permissao').first().waitFor({ timeout: 15000 });

    for (const px of [400, 320]) {
      const w = await larguraPainel(page, px);
      conferir(Math.abs(w - px) <= 1, `painel forçado a ${px} px (${w})`);
      const subs = await page.locator('#vista-porti [data-subvista]').evaluateAll((l) => l.map((b) => b.getAttribute('data-subvista')));
      for (const sub of subs.length ? subs : ['tudo']) {
        await page.locator(`#vista-porti [data-subvista="${sub}"]`).first().click().catch(() => null);
        await page.waitForTimeout(250);
        if (await page.locator('#vista-porti ul.lista').count() === 0) continue;
        await conferirSemVazamento(page, '#vista-porti', `Por ti/${sub} @${px}`);
      }
      await page.locator('#vista-porti [data-subvista="tudo"]').first().click().catch(() => null);
      await page.waitForTimeout(250);
      if (px === 400) await page.screenshot({ path: join(SAIDA, `${ROTULO}-desktop-dividido-porti-400.png`) });

      await ativarAba(page, 'Caixa');
      await page.locator('#vista-caixa .caixa-lista .cartao-sessao').first().waitFor({ timeout: 10000 });
      await conferirSemVazamento(page, '#vista-caixa', `Caixa @${px}`);
      if (px === 400) await page.screenshot({ path: join(SAIDA, `${ROTULO}-desktop-dividido-caixa-400.png`) });
      await ativarAba(page, 'Por ti');
    }

    // ---------- Faixa com 15 abas no painel da direita, com a divisória em 70/30 pelo teclado (vale entre
    // renders, ao contrário da largura forçada); o "+" abre no painel que já tem "Nova aba" ----------
    await page.evaluate(() => document.querySelector('.split-no')?.style.removeProperty('grid-template-columns'));
    await page.locator('.split-div').focus();
    for (let i = 0; i < 4; i++) await page.keyboard.press('ArrowRight');
    await page.locator('.split-no[data-split="70"]').waitFor({ timeout: 3000 });
    const larguraDir = await page.evaluate((sel) => Math.round(document.querySelector(sel).getBoundingClientRect().width), PAINEL_DIR);
    conferir(larguraDir <= 400, `painel da direita estreito pela divisória 70/30 (${larguraDir} px)`);
    const direita = page.locator(PAINEL_DIR);
    await page.evaluate(() => document.activeElement && document.activeElement.blur());
    for (let i = 0; i < 20 && await direita.locator('.aba-nav').count() < 15; i++) {
      // Alt+T (o "+" logo depois de dividir repete a chave `nova:<uid>` da aba do 2º painel e só foca ela)
      await page.keyboard.press('Alt+t');
      await quadro(page);
    }
    await page.waitForTimeout(200);
    let m = await medirFaixa(page);
    conferir(m.n >= 15, `faixa com ${m.n} abas`);
    conferir(m.rola, 'faixa rola na horizontal quando as abas não cabem');
    conferirFaixa(m, 'faixa (última ativa)');
    await page.screenshot({ path: join(SAIDA, `${ROTULO}-desktop-dividido-15-abas.png`) });

    await direita.locator('.aba-nav').first().click();
    await quadro(page);
    await page.waitForTimeout(100);
    conferirFaixa(await medirFaixa(page), 'faixa (1ª ativa)');

    // Ativar pela lista "v" a última aba, que está fora da vista
    await direita.locator('.barra-abas-acoes [aria-label="Listar todas as abas"]').click();
    await page.locator('.abas-pop-ir').last().click();
    await quadro(page);
    await page.waitForTimeout(100);
    m = await medirFaixa(page);
    conferirFaixa(m, 'faixa (última ativada pela lista)');

    // 25 abas: mesmas medidas com a faixa bem mais longa que o painel
    await page.evaluate(() => document.activeElement && document.activeElement.blur());
    for (let i = 0; i < 20 && await direita.locator('.aba-nav').count() < 25; i++) {
      await page.keyboard.press('Alt+t');
      await quadro(page);
    }
    await page.waitForTimeout(200);
    m = await medirFaixa(page);
    conferir(m.n >= 25, `faixa com ${m.n} abas (meta 25)`);
    conferirFaixa(m, 'faixa 25 (última ativa)');
    await page.screenshot({ path: join(SAIDA, `${ROTULO}-desktop-dividido-25-abas.png`) });
    await direita.locator('.aba-nav').first().click();
    await quadro(page);
    await page.waitForTimeout(100);
    conferirFaixa(await medirFaixa(page), 'faixa 25 (1ª ativa)');
    conferir(erros.length === 0, `desktop sem erro de página (${erros.slice(0, 2).join(' | ')})`);
    await ctx.close();
  }

  // ---------- Celular (390 × 844): prints e as mesmas medidas ----------
  {
    const ctx = await navegador.newContext({ baseURL: alvo, viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true });
    const page = await ctx.newPage();
    await entrar(page);
    await page.goto('/por-ti');
    await page.locator('#vista-porti .permissao').first().waitFor({ timeout: 15000 });
    await page.waitForTimeout(250);
    const subsCel = await page.locator('#vista-porti [data-subvista]').evaluateAll((l) => [...new Set(l.map((b) => b.getAttribute('data-subvista')))]);
    for (const sub of subsCel.length ? subsCel : ['tudo']) {
      await page.locator(`#vista-porti [data-subvista="${sub}"]`).first().click().catch(() => null);
      await quadro(page);
      await page.waitForTimeout(120);
      await conferirSemVazamento(page, '#vista-porti', `Por ti/${sub}/celular 390`, sub === 'tudo');
    }
    await page.locator('#vista-porti [data-subvista="tudo"]').first().click().catch(() => null);
    await quadro(page);
    await page.screenshot({ path: join(SAIDA, `${ROTULO}-celular-porti-390.png`) });
    await page.goto('/caixa');
    await page.locator('#vista-caixa .caixa-lista .cartao-sessao').first().waitFor({ timeout: 10000 });
    await conferirSemVazamento(page, '#vista-caixa', 'Caixa/celular 390');
    // Fila parada do compositor: cabeçalho com aviso e "Soltar fila", item com Editar, Enviar já e Tirar,
    // com a mesma marcação de conversa.js, montada na largura da Caixa no celular
    await page.evaluate((longo) => {
      const el = (tag, classe, texto, ...filhos) => {
        const e = document.createElement(tag);
        if (classe) e.className = classe;
        if (texto) e.textContent = texto;
        e.append(...filhos);
        return e;
      };
      const ul = el('ul', 'fila-lista');
      for (const i of [1, 2, 3]) {
        ul.append(el('li', 'fila-item', '', el('span', 'pos', `${i}.`), el('span', 'txt', longo),
          el('button', 'botao pequeno', 'Editar'), el('button', 'botao pequeno', 'Enviar já'), el('button', 'botao pequeno perigo', 'Tirar')));
      }
      const d = el('div', '', '', el('div', 'fila parada', '',
        el('div', 'fila-cab', '', el('span', 'rot', 'Fila parada · 3'),
          el('span', 'apoio', 'Pausada depois de Parar: nada sai sem tua revisão.'),
          el('button', 'botao primario pequeno', 'Soltar fila')),
        ul));
      d.id = 'fila-teste';
      document.querySelector('#vista-caixa').prepend(d);
    }, LONGO);
    await quadro(page);
    await conferirSemVazamento(page, '#fila-teste', 'Fila parada/celular 390', false);
    await page.evaluate(() => document.getElementById('fila-teste')?.remove());
    await page.screenshot({ path: join(SAIDA, `${ROTULO}-celular-caixa-390.png`) });
    await ctx.close();
  }
} catch (e) {
  conferir(false, `exceção: ${e && e.stack ? e.stack.split('\n').slice(0, 3).join(' ') : e}`);
} finally {
  await navegador.close();
  sim.servidor.close();
}

process.stdout.write(`\n${falhas ? `FALHOU: ${falhas} conferência(s)` : 'OK'} · prints em ${SAIDA}\n`);
process.exit(falhas ? 1 : 0);
