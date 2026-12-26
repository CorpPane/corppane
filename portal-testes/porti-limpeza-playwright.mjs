#!/usr/bin/env node
// CorpPane · Prova real no Chromium das duas limpezas do #102844, contra o servidor simulado N3-A:
// desktop 1440×900, celular 360×800 e 430×932, claro e escuro (6 passadas, 3 de cada vez).
// 1) Por ti › Avisos: "Marcar todos como lidos" pergunta com a contagem, cancelar não manda nada, confirmar zera tudo
//    num pedido só (crítico e atenção inclusive) e o sino apaga mesmo com o contador do servidor guardando sobra.
// 2) "Limpar chats antigos" em Por ti e, no desktop, em Conversas: servidor sem a rota (404) explica e não abre chat de
//    correção; prévia sem contar chat duas vezes, quem espera algo vem desmarcado, "Concluir" sempre à vista, só conclui
//    no clique, e o que estava aberto em Conversas sai das ativas.
// Sempre: 0 overflow-x, alvos >= 40 px, 0 atributo style, 0 CSP e 0 erro JS.
//
// Uso: node portal-testes/porti-limpeza-playwright.mjs [--saida /tmp/porti-limpeza-prints]

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/porti-limpeza-prints';
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback require */ }
  return createRequire(import.meta.url)('playwright');
}

const TOTAL_AVISOS = 260;
const CRITICOS = 3;
const ATENCAO = 5;
const SOBRA = 6;
const semear = () => {
  const agora = Math.floor(Date.now() / 1000);
  return Array.from({ length: TOTAL_AVISOS }, (_, i) => ({
    id: `av-${String(i + 1).padStart(3, '0')}`,
    titulo: i < CRITICOS ? `Rotina parada por falha seguida (${i + 1})` : i < CRITICOS + ATENCAO ? `Conta perto do limite (${i + 1})` : `Rotina #${i + 1} concluída`,
    detalhe: 'Execução terminou.',
    gravidade: i < CRITICOS ? 'critico' : i < CRITICOS + ATENCAO ? 'atencao' : 'info',
    categoria: 'rotina',
    origem_tipo: i % 3 ? 'sistema' : 'rotina',
    origem_id: `rot-${i + 1}`,
    rota_destino: '/agenda/rotinas',
    lido: false,
    criado_em: agora - 60 - i * 30,
    atualizado_em: agora - 60 - i * 30,
  }));
};

const ANTIGOS = 120; // do app antigo e parados
const PARADOS = 70; // recentes parados há mais de 24 h
const ESPERANDO = 25; // recentes parados que anotaram o que falta (mais um, que está na lista de Conversas)
const FORA = 2; // do app antigo com mensagem agendada
const chatsDeTeste = () => [
  ...Array.from({ length: ANTIGOS }, (_, i) => ({ id: 100 + i, titulo: `Conversa do app antigo ${i + 1}`, situacao: i % 2 ? 'esperando' : '', horas: 900 })),
  ...Array.from({ length: FORA }, (_, i) => ({ id: 900 + i, titulo: `Antiga com lembrete ${i + 1}`, situacao: 'trabalhando', horas: 900, agendado: true })),
  ...Array.from({ length: PARADOS }, (_, i) => ({ id: 104000 + i, titulo: `Conferir a entrega do lote de ofertas da semana e responder à equipe ${i + 1}`, situacao: i % 2 ? 'parou' : 'trabalhando', horas: 50 })),
  ...Array.from({ length: ESPERANDO }, (_, i) => ({ id: 104500 + i, titulo: `Esperando o login do parceiro ${i + 1}`, situacao: 'esperando', horas: 40 })),
  { id: 104600, titulo: 'Subir a página do evento', situacao: 'esperando', horas: 60, sessao: 's-espera' }, // está na lista de Conversas
  { id: 105001, titulo: 'Chat de hoje', situacao: 'trabalhando', horas: 1 },
  { id: 105002, titulo: 'Chat com dúvida aberta', situacao: 'esperando', horas: 90, duvida: true },
];

let total = 0;
let falhas = 0;
const { chromium } = await carregarPlaywright();
const browser = await chromium.launch();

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
  sim.n3a.estado.avisos.splice(0);
  await fetch(`${alvo}/_n3a/avisos`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ itens: semear() }) });
  sim.n3a.estado.sobraContador = SOBRA;
  const naoLidos = () => sim.n3a.estado.avisos.filter((a) => !a.lido).length;

  const ctx = await browser.newContext({ viewport: { width: largura, height: altura }, colorScheme: tema === 'escuro' ? 'dark' : 'light', hasTouch: celular });
  const page = await ctx.newPage();
  page.setDefaultTimeout(10000);
  const erros = [];
  const pedidos = [];
  page.on('pageerror', (e) => erros.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    // 401 antes do login e o 404 da rota ausente são esperados; o resto, não
    if (m.type() === 'error' && !/status of (401|404)/.test(m.text())) erros.push(m.text());
  });
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (r.method() === 'POST' || u.pathname === '/api/orq/estado') pedidos.push({ metodo: r.method(), caminho: u.pathname, corpo: r.postData() ? JSON.parse(r.postData()) : null });
  });
  const mandados = (caminho) => pedidos.filter((p) => p.caminho === caminho);

  // print com o cursor como está: o padrão do Playwright deixa `style=""` nos campos
  const print = (arquivo) => page.screenshot({ path: join(SAIDA, `${arquivo}-${nome}.png`), caret: 'initial' });
  const medir = async (rotulo, seletor, { alvos = true } = {}) => {
    const m = await page.evaluate((sel) => {
      const doc = document.documentElement;
      const raiz = document.querySelector(sel);
      const r = raiz.getBoundingClientRect();
      const alvos = [...raiz.querySelectorAll('button, a.botao, summary, label')].filter((b) => b.getBoundingClientRect().width > 0);
      return {
        sw: doc.scrollWidth,
        cw: doc.clientWidth,
        dentro: r.left >= -0.5 && r.right <= doc.clientWidth + 0.5 && raiz.scrollWidth <= raiz.clientWidth + 1,
        vazam: [...raiz.querySelectorAll('*')].filter((el) => el.getBoundingClientRect().right > r.right + 1).length,
        inline: document.querySelectorAll('[style]').length,
        baixos: alvos.filter((b) => b.getBoundingClientRect().height < 39.5).map((b) => `${b.textContent.trim().slice(0, 24)}=${b.getBoundingClientRect().height}`),
      };
    }, seletor);
    conferir(m.sw <= m.cw && m.dentro && m.vazam === 0, `${rotulo}: 0 overflow-x (${m.sw} <= ${m.cw}, ${m.vazam} fora)`);
    conferir(m.inline === 0, `${rotulo}: 0 atributo style`);
    if (celular && alvos) conferir(m.baixos.length === 0, `${rotulo}: alvos >= 40 px (${m.baixos.join(', ') || 'ok'})`);
  };
  // no cabeçalho, título e ação principal numa linha só
  const umaLinha = (sel) => page.evaluate((s) => {
    const cab = document.querySelector(s);
    const alturas = [...cab.children].map((el) => el.getBoundingClientRect()).filter((r) => r.width > 0);
    return cab.getBoundingClientRect().height <= Math.max(...alturas.map((r) => r.height)) + 1;
  }, sel);
  const dlg = page.locator('dialog[open]');
  const texto = (sel) => page.locator(sel).innerText();

  try {
    await page.addInitScript((t) => { try { localStorage.setItem('portal.tema', t); } catch { /* ok */ } }, tema);
    await page.goto(`${alvo}/por-ti`, { waitUntil: 'domcontentloaded' });
    await page.locator('#acesso input[name="pessoa"]').fill('ana');
    await page.locator('#acesso input[name="senha"]').fill(sim.credenciais.senha);
    await page.locator('#acesso button[type="submit"]').first().click();
    await page.locator('#casca:not([hidden])').waitFor();

    // 1) avisos
    await page.locator('#vista-porti [data-subvista="avisos"]').click();
    await page.locator('#vista-porti article.n3a-aviso').first().waitFor();
    conferir(await texto('#vista-porti [data-filtro="nao_lidos"]') === `Não lidos (${TOTAL_AVISOS + SOBRA})`, 'a aba abre com o total do servidor');
    await print('01-avisos');
    await page.locator('[data-acao="avisos-lidos"]').click();
    await dlg.waitFor();
    const pergunta = await texto('dialog[open]');
    conferir(pergunta.includes(`Marcar ${TOTAL_AVISOS + SOBRA} avisos como lidos?`), 'a pergunta traz a contagem');
    conferir(pergunta.includes(`Inclui ${CRITICOS} críticos e os de atenção. Não dá para desfazer, e só 200 ficam no histórico.`), 'a pergunta diz o que entra junto e que não volta');
    await medir('pergunta dos avisos', 'dialog[open]');
    await print('02-avisos-pergunta');
    await dlg.getByRole('button', { name: 'Cancelar' }).click();
    await dlg.waitFor({ state: 'detached' });
    conferir(naoLidos() === TOTAL_AVISOS && !mandados('/api/v1/por-ti/avisos/marcar-lidos').length, 'cancelar não marca nada');

    await page.locator('[data-acao="avisos-lidos"]').click();
    await dlg.locator('[data-confirmar]').click();
    await page.locator('#vista-porti [data-vazio="n3a-avisos"]').waitFor();
    const lotes = mandados('/api/v1/por-ti/avisos/marcar-lidos');
    conferir(lotes.length === 1 && JSON.stringify(lotes[0].corpo) === '{"filtro":"nao_lidos"}', `um pedido só zera tudo (${JSON.stringify(lotes.map((l) => l.corpo))})`);
    conferir(naoLidos() === 0, 'no servidor não sobra nenhum, crítico e atenção inclusive');
    conferir(await page.locator('.aviso-flutua', { hasText: `${TOTAL_AVISOS} avisos marcados como lidos.` }).count() === 1, 'a tela diz quantos o servidor marcou');
    conferir(await texto('#vista-porti [data-filtro="nao_lidos"]') === 'Não lidos (0)', 'a contagem zera, mesmo com sobra no contador do servidor');
    conferir(await page.locator('[data-acao="avisos-lidos"]').count() === 0, 'sem não lidos o botão some');
    const sino = await page.evaluate(() => { const c = document.getElementById('contador-sino'); return !c || c.hidden || c.textContent === '0' || c.textContent === ''; });
    conferir(sino, 'o sino apaga');
    await medir('avisos zerados', '#vista-porti');
    await print('03-avisos-zerados');

    // 2) limpar chats: servidor de antes da rota
    const btPorTi = page.locator('#vista-porti [data-acao="limpar-chats"]');
    await medir('cabeçalho de Por ti', '#vista-porti .vista-cab');
    await btPorTi.click();
    await dlg.locator('[data-limpeza="sem-rota"]').waitFor();
    conferir((await texto('dialog[open]')).includes('O servidor ainda não faz esta limpeza.'), 'sem a rota no servidor, o diálogo explica');
    conferir(await dlg.locator('[data-acao="limpeza-concluir"]').isHidden(), 'e não oferece concluir');
    await page.waitForTimeout(400);
    conferir(!mandados('/api/orq/itens').length, 'o 404 não abre chat de correção sozinho');
    await print('04-chats-sem-rota');
    await dlg.getByRole('button', { name: 'Fechar' }).last().click();
    await dlg.waitFor({ state: 'detached' });

    // servidor com a rota
    sim.mundo.chatsLote = chatsDeTeste();
    const chat = (id) => sim.mundo.chatsLote.find((c) => c.id === id);
    const espera = sim.mundo.criarSessao({ no: 'no-estacao', dono: 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/srv/trabalho/evento', modo: { classe: 'pergunta_sempre' }, titulo: 'Subir a página do evento', sessao: 's-espera', area: 'trabalho' });
    sim.mundo.mudarEstado(espera, 'fechada');
    espera.orq = { conversa_id: 104600, situacao: 'esperando', espera: 'Aprovar a subida', esperando_ok: true, motivo_espera: 'subir' };

    await page.goto(`${alvo}/conversas`, { waitUntil: 'domcontentloaded' });
    const btConversas = page.locator('#vista-conversas [data-acao="limpar-chats"]');
    await btConversas.waitFor({ state: 'attached' });
    await page.locator('#vista-conversas [data-sessao="s-espera"]').first().waitFor();
    conferir(await btConversas.isVisible() === !celular, celular ? 'no celular a ação fica só em Por ti' : 'a ação aparece em Conversas');
    conferir(await umaLinha('#vista-conversas .vista-cab'), 'o cabeçalho de Conversas segue numa linha, com "Nova conversa"');
    await medir('cabeçalho de Conversas', '#vista-conversas .vista-cab');
    await print('05-conversas');
    const aba = async (id) => Number((await texto(`#vista-conversas [data-filtro="${id}"] .sub-cont`)).trim());
    const antes = { ativas: await aba('ativas'), concluidas: await aba('concluidas') };

    let abrir = btConversas;
    if (celular) {
      await page.goto(`${alvo}/por-ti`, { waitUntil: 'domcontentloaded' });
      abrir = btPorTi;
      await page.locator('#vista-porti [data-esperando-ok-item="ses:s-espera"]').waitFor();
      // novidade com a lista parada: o "Atualizar" ganha o número, e o cabeçalho não pode crescer
      await page.locator('#vista-porti h1').click();
      sim.mundo.publicar(null, 'sessao.situacao', { sessao: 's-deps', conversa_id: 42, situacao: 'esperando', resumo: '', espera: 'Aprovar a subida', situacao_em: Date.now(), esperando_ok: true, motivo_espera: 'subir' }, { visivelPara: () => true });
      await page.locator('#vista-porti [data-porti-novas]:not([hidden])').waitFor();
      conferir(await umaLinha('#vista-porti .vista-cab'), 'o cabeçalho de Por ti segue numa linha com o número no "Atualizar"');
      await medir('cabeçalho de Por ti com novidade', '#vista-porti .vista-cab');
      await print('05-porti-novidade');
    }

    pedidos.length = 0;
    await abrir.click();
    const btOk = dlg.locator('[data-acao="limpeza-concluir"]');
    await btOk.waitFor();
    const qtds = await dlg.locator('.limpeza-qtd').allInnerTexts();
    conferir(qtds.join() === `${ANTIGOS},${PARADOS},${ESPERANDO + 1}`, `os grupos não repetem chat (${qtds.join()})`);
    const marcados = await dlg.locator('input[data-grupo]').evaluateAll((l) => l.map((i) => `${i.dataset.grupo}:${i.checked}`).join());
    conferir(marcados === 'antigos:true,parados:true,esperando:false', `quem espera algo vem desmarcado (${marcados})`);
    conferir(await btOk.innerText() === `Concluir ${ANTIGOS + PARADOS} chats`, 'o botão diz quantos vai concluir');
    conferir((await texto('[data-limpeza="fora"]')).startsWith(`${FORA} chats do app antigo ficam de fora`), 'os do app antigo com mensagem agendada ficam de fora, e a tela diz');
    conferir(mandados('/api/orq/conversas/concluir-lote').every((p) => p.corpo.dry_run === true), 'abrir só pede a prévia');
    await medir('prévia', 'dialog[open]');
    await print('06-chats-previa');

    await dlg.locator('input[data-grupo="esperando"]').check();
    conferir(await btOk.innerText() === `Concluir ${ANTIGOS + PARADOS + ESPERANDO + 1} chats`, 'marcar o grupo soma no botão');
    await dlg.locator('input[data-grupo="esperando"]').uncheck();
    for (const lista of await dlg.locator('.limpeza-lista summary').all()) await lista.click();
    const amostra = await dlg.locator('.limpeza-lista').first().innerText();
    conferir(amostra.includes('Conversa do app antigo 1') && amostra.includes(`Mostrando 50 de ${ANTIGOS}.`), 'dá para ver quais são');
    const naTela = async (alvoEl) => { const r = await alvoEl.boundingBox(); return !!r && r.y >= 0 && r.y + r.height <= altura; };
    conferir(await naTela(btOk) && await naTela(dlg.locator('h2')), 'com as listas abertas, o título e o "Concluir" seguem à vista');
    await medir('prévia com as listas abertas', 'dialog[open]');
    await print('07-chats-lista');

    chat(104000).horas = 0; // alguém falou neste chat com o diálogo aberto
    pedidos.length = 0;
    await btOk.click();
    await dlg.waitFor({ state: 'detached' });
    const feitos = ANTIGOS + PARADOS - 1;
    conferir(await page.locator('.aviso-flutua', { hasText: `${feitos} chats concluídos.` }).count() === 1, 'a tela diz quantos o servidor concluiu');
    conferir(sim.mundo.chatsLote.filter((c) => c.situacao === 'concluida').length === feitos, 'no servidor concluiu só o que a prévia mostrou');
    conferir(chat(104000).situacao !== 'concluida', 'quem voltou a andar com o diálogo aberto ficou de fora');
    conferir(chat(104500).situacao === 'esperando' && chat(900).situacao === 'trabalhando' && chat(105001).situacao === 'trabalhando' && chat(105002).situacao === 'esperando', 'esperando, agendado, de hoje e com dúvida seguem abertos');
    await page.waitForTimeout(300);
    conferir(mandados('/api/orq/estado').length > 0, 'a tela busca o estado de novo');

    await abrir.click();
    await dlg.locator('input[data-grupo="esperando"]').waitFor();
    conferir(await dlg.locator('input[data-grupo]').count() === 1 && await btOk.isDisabled(), 'reabrir mostra só quem espera algo, sem nada marcado');
    await print('08-chats-sobraram');
    await dlg.locator('input[data-grupo="esperando"]').check();
    await btOk.click();
    await dlg.waitFor({ state: 'detached' });
    conferir(sim.mundo.chatsLote.filter((c) => c.situacao === 'concluida').length === feitos + ESPERANDO + 1, 'marcando, quem espera algo também é concluído');
    if (celular) {
      await page.locator('#vista-porti [data-esperando-ok-item="ses:s-espera"]').waitFor({ state: 'detached' });
      conferir(true, 'o chat concluído sai de "Esperando teu ok"');
    } else {
      await page.waitForTimeout(400);
      const depois = { ativas: await aba('ativas'), concluidas: await aba('concluidas') };
      conferir(depois.ativas === antes.ativas - 1 && depois.concluidas === antes.concluidas + 1, `em Conversas ele passa de Ativas para Concluídas (${JSON.stringify(antes)} → ${JSON.stringify(depois)})`);
    }
    await medir('depois de concluir', celular ? '#vista-porti' : '#vista-conversas', { alvos: false });
    await print('09-depois');

    await abrir.click();
    await dlg.locator('[data-limpeza="vazio"]').waitFor();
    conferir(await btOk.isHidden(), 'sem nada para limpar, a tela diz e não oferece concluir');
    await print('10-chats-vazio');
    await page.keyboard.press('Escape');
    await dlg.waitFor({ state: 'detached' });
    conferir(true, 'Esc fecha');
  } catch (e) {
    conferir(false, `o roteiro parou no meio (${String(e.message).split('\n')[0]})`);
    await print('99-parou').catch(() => {});
  } finally {
    conferir(erros.length === 0, `0 erros JS e 0 CSP (${erros.slice(0, 3).join(' | ') || 'ok'})`);
    await ctx.close();
    await sim.fechar();
  }
  process.stdout.write(`${linhas.join('\n')}\n`);
}

const fila = [
  ['1440-claro', 1440, 900, 'claro'], ['360-claro', 360, 800, 'claro'], ['430-claro', 430, 932, 'claro'],
  ['1440-escuro', 1440, 900, 'escuro'], ['360-escuro', 360, 800, 'escuro'], ['430-escuro', 430, 932, 'escuro'],
];
const operario = async () => { for (let f = fila.shift(); f; f = fila.shift()) await passada(...f); };
await Promise.all([operario(), operario(), operario()]);
await browser.close();
process.stdout.write(`\n${total - falhas} de ${total} conferências ok · prints em ${SAIDA}\n`);
process.exit(falhas ? 1 : 0);
